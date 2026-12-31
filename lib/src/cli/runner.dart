/// The command-line interface.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:args/args.dart';
import 'package:args/command_runner.dart';
import 'package:path/path.dart' as p;

import '../configuration/config.dart';
import '../configuration/template.dart';
import '../core/baseline.dart';
import '../core/engine.dart';
import '../core/model.dart';
import '../core/policy.dart';
import '../core/process.dart';
import '../core/project.dart';
import '../core/redact.dart';
import '../core/rule.dart';
import '../dependencies/pub_api.dart';
import '../reporting/html_report.dart';
import '../reporting/json_report.dart';
import '../reporting/markdown_report.dart';
import '../reporting/terminal_report.dart';
import '../rules/custom.dart';
import '../rules/registry.dart';
import '../version.dart';

/// Exit codes. These are part of the public contract.
abstract final class ExitCodes {
  /// The audit ran and nothing reached the threshold.
  static const success = 0;

  /// Findings reached the threshold, or the score is below the minimum.
  static const findings = 1;

  /// A check failed to run, or with `--strict`, one was skipped.
  static const incomplete = 2;

  /// Wrong command-line usage.
  static const usage = 64;

  /// The configuration or baseline file is invalid.
  static const config = 65;

  /// The project could not be read.
  static const noProject = 66;

  /// A bug in the tool.
  static const internal = 70;

  /// A report could not be written.
  static const cannotWrite = 73;
}

/// Where the CLI writes and what it uses. Tests replace parts of it.
class CliEnvironment {
  /// Creates an environment.
  CliEnvironment({
    StringSink? out,
    StringSink? err,
    DateTime Function()? now,
    PubApi Function()? pub,
    this.extraRules = const [],
  }) : out = out ?? stdout,
       err = err ?? stderr,
       now = now ?? DateTime.now,
       pub = pub ?? HttpPubApi.new;

  /// Standard output.
  final StringSink out;

  /// Standard error.
  final StringSink err;

  /// Clock.
  final DateTime Function() now;

  /// Creates the pub.dev client.
  final PubApi Function() pub;

  /// Rules added in code.
  final List<Rule> extraRules;
}

/// Runs the CLI and returns the exit code.
///
/// Pass [environment] with `extraRules` to build your own executable with
/// rules written in Dart. See `example/custom_rules.dart`.
Future<int> runFlutterGuard(
  List<String> arguments, {
  CliEnvironment? environment,
}) async {
  final env = environment ?? CliEnvironment();
  final runner = _Runner(env)
    ..addCommand(_InitCommand(env))
    ..addCommand(_AuditCommand(env))
    ..addCommand(_ReportCommand(env))
    ..addCommand(_BaselineCommand(env))
    ..addCommand(_RulesCommand(env))
    ..addCommand(_DoctorCommand(env))
    ..addCommand(_VersionCommand(env));
  try {
    return await runner.run(arguments) ?? ExitCodes.success;
  } on UsageException catch (e) {
    env.err.writeln(e);
    return ExitCodes.usage;
  } on ConfigException catch (e) {
    env.err.writeln('Configuration error: ${Redactor.clean('$e')}');
    return ExitCodes.config;
  } on ProjectException catch (e) {
    env.err.writeln(Redactor.clean('$e'));
    return ExitCodes.noProject;
  } on _CannotWrite catch (e) {
    env.err.writeln('Could not write ${e.path}: ${e.reason}');
    return ExitCodes.cannotWrite;
  } on Object catch (e, stack) {
    env.err.writeln(
      'flutter_guard hit an internal error (${e.runtimeType}). Please report '
      'it at $toolUrl/issues',
    );
    if (Platform.environment['FLUTTER_GUARD_DEBUG'] == '1') {
      env.err.writeln(Redactor.clean('$e\n$stack'));
    }
    return ExitCodes.internal;
  }
}

class _CannotWrite implements Exception {
  const _CannotWrite(this.path, this.reason);
  final String path;
  final String reason;
}

class _Runner extends CommandRunner<int> {
  _Runner(this.env)
    : super(
        'flutter_guard',
        'Audits a Flutter project for production readiness. Runs locally and '
            'never changes your source code.',
      ) {
    argParser.addFlag('version', negatable: false, help: 'Print the version.');
  }

  final CliEnvironment env;

  @override
  void printUsage() => env.out.writeln(usage);

  @override
  Future<int?> runCommand(ArgResults topLevelResults) async {
    if (topLevelResults.flag('version')) {
      env.out.writeln(packageVersion);
      return ExitCodes.success;
    }
    return super.runCommand(topLevelResults);
  }
}

abstract class _Command extends Command<int> {
  _Command(this.env);

  final CliEnvironment env;

  @override
  void printUsage() => env.out.writeln(usage);

  void addPath() => argParser.addOption(
    'path',
    abbr: 'p',
    defaultsTo: '.',
    help: 'Project directory.',
    valueHelp: 'dir',
  );

  String get projectPath => argResults!.option('path')!;

  List<Rule> rulesFor(GuardConfig config) => [
    ...builtInRules,
    ...env.extraRules,
    for (final c in config.customRules) customRule(c),
  ];
}

abstract class _AuditingCommand extends _Command {
  _AuditingCommand(super.env) {
    addPath();
    argParser
      ..addOption(
        'config',
        help: 'Configuration file. Defaults to flutter_guard.yaml.',
        valueHelp: 'file',
      )
      ..addFlag(
        'ignore-config',
        negatable: false,
        help:
            'Do not read the configuration or baseline of the project. For '
            'code you do not trust.',
      )
      ..addSeparator('What to check (default: everything)')
      ..addFlag('security', negatable: false, help: 'Security and Firebase.')
      ..addFlag('firebase', negatable: false, help: 'Firebase only.')
      ..addFlag('dependencies', negatable: false, help: 'Packages.')
      ..addFlag('quality', negatable: false, help: 'Code quality and tests.')
      ..addFlag('release', negatable: false, help: 'Platform and release.')
      ..addMultiOption(
        'platform',
        allowed: [for (final p in AuditPlatform.values) p.name],
        help: 'Limit platform checks. Repeat or separate with commas.',
      )
      ..addMultiOption(
        'rule',
        help: 'Run only these rule IDs.',
        valueHelp: 'id',
      )
      ..addSeparator('How to check')
      ..addFlag(
        'offline',
        negatable: false,
        help: 'Never contact pub.dev. Online checks are listed as skipped.',
      )
      ..addFlag(
        'run-tools',
        negatable: false,
        help:
            'Also run "dart analyze" and "dart format". Only for projects you '
            'trust: analyzer plugins can run project code.',
      )
      ..addOption(
        'baseline',
        help: 'Baseline file. Defaults to ${Baseline.fileName} if present.',
        valueHelp: 'file',
      )
      ..addFlag(
        'ignore-baseline',
        negatable: false,
        help: 'Report baseline findings as well.',
      );
  }

  late GuardConfig config;

  Future<AuditResult> audit({
    bool showProgress = false,
    TerminalStyle? style,
    bool useBaseline = true,
  }) async {
    final args = argResults!;
    if (args.rest.isNotEmpty) {
      usageException(
        'Unexpected argument "${args.rest.first}". Use --path for the project.',
      );
    }
    final bare = args.flag('ignore-config');
    config = bare && args.option('config') == null
        ? const GuardConfig()
        : loadConfig(projectPath, args.option('config'));
    final rules = rulesFor(config);
    final known = {for (final r in rules) r.info.id};
    final ids = args.multiOption('rule').map((s) => s.toUpperCase()).toSet();
    for (final id in ids.difference(known)) {
      usageException('Unknown rule "$id". See "flutter_guard rules list".');
    }
    for (final id in {
      ...config.ruleOverrides.keys,
      for (final i in config.ignore) i.rule,
    }.difference(known)) {
      throw ConfigException('Unknown rule "$id".');
    }

    final project = await Project.load(projectPath, exclude: config.exclude);
    final baselinePath =
        args.option('baseline') ?? p.join(project.root, Baseline.fileName);
    Baseline? baseline;
    if (useBaseline &&
        !args.flag('ignore-baseline') &&
        !(bare && args.option('baseline') == null)) {
      final file = File(baselinePath);
      if (file.existsSync()) {
        try {
          baseline = Baseline.parse(file.readAsStringSync());
        } on FormatException {
          throw ConfigException('$baselinePath is not a valid baseline file.');
        }
      } else if (args.option('baseline') != null) {
        throw ConfigException('$baselinePath does not exist.');
      }
    }

    final modules = <AuditModule>{
      if (args.flag('security')) ...{
        AuditModule.security,
        AuditModule.firebase,
      },
      if (args.flag('firebase')) AuditModule.firebase,
      if (args.flag('dependencies')) AuditModule.dependencies,
      if (args.flag('quality')) AuditModule.codeQuality,
      if (args.flag('release')) ...{
        AuditModule.platform,
        AuditModule.releaseReadiness,
      },
    };
    final platforms = {
      for (final name in args.multiOption('platform'))
        AuditPlatform.values.byName(name),
    };
    final pub = args.flag('offline') ? null : env.pub();
    final progress = showProgress && stderr.hasTerminal;
    try {
      return await AuditEngine(rules).run(
        AuditContext(
          project: project,
          config: config,
          now: env.now(),
          pub: pub,
          platforms: platforms.isEmpty ? null : platforms,
        ),
        selection: RuleSelection(
          modules: modules.isEmpty ? null : modules,
          platforms: platforms.isEmpty ? null : platforms,
          ids: ids.isEmpty ? null : ids,
        ),
        baseline: baseline,
        runTools: args.flag('run-tools'),
        onProgress: progress
            ? (done, total, next) => stderr.write(
                '\r\x1B[K${style!.bar(done * 100 ~/ total)} $done/$total ${next.title}',
              )
            : null,
      );
    } finally {
      pub?.close();
      if (progress) stderr.write('\r\x1B[K');
    }
  }
}

/// Reads the configuration for [project].
GuardConfig loadConfig(String project, String? explicit) {
  final file = File(explicit ?? p.join(project, GuardConfig.fileName));
  if (!file.existsSync()) {
    if (explicit != null) {
      throw ConfigException('$explicit does not exist.');
    }
    return const GuardConfig();
  }
  final text = Project.readBounded(file.path);
  if (text == null) throw ConfigException('${file.path} is not readable.');
  return GuardConfig.parse(text);
}

const _extensions = {
  'json': 'report.json',
  'html': 'report.html',
  'markdown': 'report.md',
  'sarif': 'report.sarif',
};

String _render(String format, AuditResult result, String prefix) =>
    switch (format) {
      'json' => jsonReport(result),
      'html' => htmlReport(result),
      'markdown' => markdownReport(result),
      'sarif' => sarifReport(result, pathPrefix: prefix.replaceAll(r'\', '/')),
      _ => throw ArgumentError(format),
    };

/// Writes [content] to [path].
///
/// With [inside], the real location has to be in that directory. This is used
/// for every path the user did not type, because the project could contain a
/// link that leads somewhere else.
void _write(String path, String content, {String? inside}) {
  try {
    final file = File(path);
    if (inside != null) {
      var existing = p.normalize(p.absolute(file.parent.path));
      while (!FileSystemEntity.isLinkSync(existing) &&
          !Directory(existing).existsSync()) {
        existing = p.dirname(existing);
      }
      final real = Directory(existing).resolveSymbolicLinksSync();
      final root = Directory(inside).resolveSymbolicLinksSync();
      if (real != root && !p.isWithin(root, real)) {
        throw _CannotWrite(path, 'a link leads outside the project');
      }
    }
    file.parent.createSync(recursive: true);
    // A link planted in the project must not redirect the write.
    if (FileSystemEntity.isLinkSync(path)) {
      throw _CannotWrite(path, 'the path is a symbolic link');
    }
    file.writeAsStringSync(content);
  } on FileSystemException catch (e) {
    throw _CannotWrite(path, e.osError?.message ?? e.message);
  }
}

class _AuditCommand extends _AuditingCommand {
  _AuditCommand(super.env) {
    argParser
      ..addSeparator('When to fail')
      ..addOption(
        'fail-on',
        allowed: [...Severity.values.map((s) => s.name), 'none'],
        help: 'Lowest severity that gives exit code 1. Default: high.',
      )
      ..addOption(
        'min-score',
        help: 'Exit with 1 when the score is lower.',
        valueHelp: '0-100',
      )
      ..addFlag(
        'strict',
        negatable: false,
        help:
            'Fail on medium findings, and exit with 2 when checks could not '
            'run.',
      )
      ..addSeparator('Output')
      ..addOption(
        'format',
        abbr: 'f',
        allowed: ['terminal', ..._extensions.keys],
        help: 'What to print to standard output.',
        defaultsTo: 'terminal',
      )
      ..addOption(
        'output-dir',
        help: 'Write the report files from the configuration here.',
        valueHelp: 'dir',
      )
      ..addOption(
        'sarif-prefix',
        defaultsTo: '',
        help: 'Path of the project inside its repository, for SARIF.',
        valueHelp: 'dir',
      )
      ..addFlag('quiet', abbr: 'q', negatable: false, help: 'One line only.')
      ..addFlag(
        'verbose',
        abbr: 'v',
        negatable: false,
        help: 'List every check and every finding.',
      )
      ..addFlag(
        'ci',
        negatable: false,
        help: 'No colours and no progress. Default when CI is set.',
      )
      ..addFlag('color', help: 'Force colours on or off.', defaultsTo: null);
  }

  @override
  String get name => 'audit';

  @override
  String get description => 'Audit a project.';

  @override
  Future<int> run() async {
    final args = argResults!;
    final minText = args.option('min-score');
    final min = minText == null ? null : int.tryParse(minText);
    if (minText != null && (min == null || min < 0 || min > 100)) {
      usageException('--min-score must be a number from 0 to 100.');
    }
    final ci = args.flag('ci') || Platform.environment['CI'] == 'true';
    final style = TerminalStyle.detect(
      stdout,
      color: args.wasParsed('color')
          ? args.flag('color')
          : args.flag('ci')
          ? false
          : null,
    );
    final format = args.option('format')!;
    final result = await audit(
      showProgress: !ci && !args.flag('quiet') && format == 'terminal',
      style: style,
    );

    if (format == 'terminal') {
      env.out.write(
        terminalReport(
          result,
          style,
          quiet: args.flag('quiet'),
          verbose: args.flag('verbose'),
        ),
      );
    } else {
      env.out.write(_render(format, result, args.option('sarif-prefix')!));
    }

    final directory =
        args.option('output-dir') ??
        p.join(projectPath, config.outputDirectory);
    for (final f in config.formats) {
      if (f == 'terminal') continue;
      final path = p.join(directory, _extensions[f]);
      _write(
        path,
        _render(f, result, args.option('sarif-prefix')!),
        inside: args.option('output-dir') == null ? projectPath : null,
      );
      if (!args.flag('quiet')) env.err.writeln('Wrote $path');
    }

    final strict = args.flag('strict');
    final failText = args.option('fail-on');
    final failOn = failText != null
        ? Severity.tryParse(failText)
        : strict && (config.failOn?.atLeast(Severity.medium) ?? true)
        ? Severity.medium
        : config.failOn;
    final score = result.score.overall;
    final minScore = min ?? config.minScore;
    if (failOn != null &&
        result.active.any((f) => f.severity.atLeast(failOn))) {
      return ExitCodes.findings;
    }
    if (minScore != null && score != null && score < minScore) {
      env.err.writeln('The score $score is below the minimum of $minScore.');
      return ExitCodes.findings;
    }
    // A check that crashed or met an unreadable file must not look like a pass.
    final incomplete = [
      for (final c in result.checks)
        if (c.status == CheckStatus.error ||
            // Offline and opt-in checks were left out on purpose.
            strict &&
                c.status == CheckStatus.skipped &&
                !(c.rule.needsNetwork && result.offline) &&
                !c.rule.needsTools &&
                !(c.note ?? '').contains('flutter_guard.yaml'))
          c.rule.id,
    ];
    if (incomplete.isNotEmpty) {
      env.err.writeln('Could not run ${incomplete.join(', ')}.');
      return ExitCodes.incomplete;
    }
    return ExitCodes.success;
  }
}

class _ReportCommand extends _AuditingCommand {
  _ReportCommand(super.env) {
    argParser
      ..addSeparator('Output')
      ..addOption(
        'format',
        abbr: 'f',
        allowed: _extensions.keys,
        mandatory: true,
        help: 'Report format.',
      )
      ..addOption(
        'output',
        abbr: 'o',
        help: 'File to write, or - for standard output.',
        valueHelp: 'file',
      )
      ..addOption('sarif-prefix', defaultsTo: '', hide: true);
  }

  @override
  String get name => 'report';

  @override
  String get description =>
      'Audit a project and write a report file. Does not fail on findings.';

  @override
  Future<int> run() async {
    final args = argResults!;
    if (!args.wasParsed('format')) {
      usageException('Choose a report with --format.');
    }
    final format = args.option('format')!;
    final result = await audit();
    final content = _render(format, result, args.option('sarif-prefix')!);
    final output = args.option('output');
    if (output == '-') {
      env.out.write(content);
      return ExitCodes.success;
    }
    final path =
        output ??
        p.join(projectPath, config.outputDirectory, _extensions[format]);
    _write(path, content, inside: output == null ? projectPath : null);
    env.out.writeln('Wrote $path');
    return ExitCodes.success;
  }
}

class _BaselineCommand extends _AuditingCommand {
  _BaselineCommand(super.env);

  @override
  String get name => 'baseline';

  @override
  String get description =>
      'Accept today\'s findings, so that only new ones fail the audit.';

  @override
  Future<int> run() async {
    final result = await audit(useBaseline: false);
    final path =
        argResults!.option('baseline') ??
        p.join(projectPath, Baseline.fileName);
    _write(
      path,
      Baseline.encode(result.active, env.now()),
      inside: argResults!.option('baseline') == null ? projectPath : null,
    );
    final serious = result.active
        .where((f) => f.severity.atLeast(Severity.high))
        .length;
    env.out.writeln(
      'Wrote ${result.active.length} findings to $path.'
      '${serious == 0 ? '' : '\n$serious of them are critical or high. They will no longer fail the audit, so plan to fix them.'}',
    );
    return ExitCodes.success;
  }
}

class _InitCommand extends _Command {
  _InitCommand(super.env) {
    addPath();
    argParser
      ..addFlag('force', negatable: false, help: 'Overwrite existing files.')
      ..addFlag(
        'github',
        negatable: false,
        help: 'Also write .github/workflows/flutter_guard.yml.',
      );
  }

  @override
  String get name => 'init';

  @override
  String get description => 'Create a commented flutter_guard.yaml.';

  @override
  Future<int> run() async {
    final project = await Project.load(projectPath);
    final files = {
      GuardConfig.fileName: configTemplate(
        project.platforms.map((e) => e.name).toList(),
      ),
      if (argResults!.flag('github'))
        '.github/workflows/flutter_guard.yml': workflowTemplate,
    };
    for (final e in files.entries) {
      final path = p.joinAll([project.root, ...e.key.split('/')]);
      if (File(path).existsSync() && !argResults!.flag('force')) {
        env.err.writeln('${e.key} already exists. Use --force to replace it.');
        return ExitCodes.usage;
      }
    }
    for (final e in files.entries) {
      _write(
        p.joinAll([project.root, ...e.key.split('/')]),
        e.value,
        inside: project.root,
      );
      env.out.writeln('Created ${e.key}');
    }
    env.out.writeln('Next: flutter_guard audit');
    return ExitCodes.success;
  }
}

class _RulesCommand extends _Command {
  _RulesCommand(super.env) {
    addSubcommand(_RulesListCommand(env));
    addSubcommand(_RulesExplainCommand(env));
  }

  @override
  String get name => 'rules';

  @override
  String get description => 'List and explain rules.';
}

class _RulesListCommand extends _Command {
  _RulesListCommand(super.env) {
    addPath();
    argParser.addFlag('json', negatable: false, help: 'Full JSON output.');
  }

  @override
  String get name => 'list';

  @override
  String get description => 'List every rule, including custom ones.';

  @override
  Future<int> run() async {
    final rules = [
      for (final r in rulesFor(loadConfig(projectPath, null))) r.info,
    ];
    if (argResults!.flag('json')) {
      env.out.writeln(
        const JsonEncoder.withIndent(
          '  ',
        ).convert([for (final r in rules) r.toJson()]),
      );
      return ExitCodes.success;
    }
    for (final r in rules) {
      env.out.writeln(
        '${r.id.padRight(12)} ${r.severity.name.padRight(9)}'
        '${(r.platform?.label ?? 'any').padRight(9)}${r.title}'
        '${r.needsNetwork ? ' [online]' : ''}${r.needsTools ? ' [--run-tools]' : ''}',
      );
    }
    env.out.writeln('\n${rules.length} rules');
    return ExitCodes.success;
  }
}

class _RulesExplainCommand extends _Command {
  _RulesExplainCommand(super.env) {
    addPath();
  }

  @override
  String get name => 'explain';

  @override
  String get description => 'Explain one rule.';

  @override
  String get invocation => 'flutter_guard rules explain <RULE_ID>';

  @override
  Future<int> run() async {
    final id = argResults!.rest.firstOrNull?.toUpperCase();
    if (id == null) usageException('Name a rule, for example FPG-SEC-001.');
    final rule = rulesFor(
      loadConfig(projectPath, null),
    ).map((r) => r.info).where((r) => r.id == id).firstOrNull;
    if (rule == null) {
      usageException('Unknown rule "$id". See "flutter_guard rules list".');
    }
    final style = TerminalStyle.detect(stdout);
    final out = env.out
      ..writeln(style.bold('${rule.id}: ${rule.title}'))
      ..writeln(
        'Severity ${rule.severity.name}, confidence ${rule.confidence.name}, '
        'category ${rule.category.label}'
        '${rule.platform == null ? '' : ', ${rule.platform!.label} only'}',
      )
      ..writeln()
      ..writeln(style.wrap(rule.why, ''))
      ..writeln()
      ..writeln(style.wrap('Fix: ${rule.fix}', ''));
    if (rule.falsePositives.isNotEmpty) {
      out
        ..writeln()
        ..writeln(
          style.wrap('Possible false positives: ${rule.falsePositives}', ''),
        );
    }
    if (rule.references.isNotEmpty) {
      out.writeln('\nReferences:');
      for (final r in rule.references) {
        out.writeln('  $r');
      }
    }
    return ExitCodes.success;
  }
}

class _DoctorCommand extends _Command {
  _DoctorCommand(super.env) {
    addPath();
    argParser.addFlag('offline', negatable: false, help: 'Skip pub.dev.');
  }

  @override
  String get name => 'doctor';

  @override
  String get description => 'Show what the audit can and cannot see here.';

  @override
  Future<int> run() async {
    final out = env.out;
    void line(bool ok, String text) =>
        out.writeln('${ok ? '[ok]     ' : '[missing]'} $text');

    out.writeln('flutter_guard $packageVersion');
    line(
      true,
      'Dart ${Platform.version.split(' ').first} on ${Platform.operatingSystem}',
    );
    final root = p.absolute(projectPath);
    final git = findExecutable('git', untrusted: root);
    line(
      git != null,
      'git${git == null ? ': committed secrets cannot be told apart from ignored ones' : ''}',
    );

    Project? project;
    try {
      project = await Project.load(projectPath);
      line(
        true,
        'Project ${Redactor.clean(project.name)} (${project.kind.name}, ${project.files.length} files)',
      );
      line(project.git.available, 'Git repository');
      line(
        project.packages != null,
        'Resolved packages${project.packages == null ? ': run "flutter pub get" to enable plugin checks' : ''}',
      );
      line(
        project.flutterRoot != null,
        'Flutter SDK${project.flutterRoot == null ? ': default SDK levels cannot be resolved' : ''}',
      );
    } on ProjectException catch (e) {
      line(false, 'Project: ${Redactor.clean('$e')}');
    }
    try {
      final config = loadConfig(projectPath, null);
      out.writeln(
        config.found
            ? '[ok]      ${GuardConfig.fileName}'
            : '[default] No ${GuardConfig.fileName}; run "flutter_guard init" to create one',
      );
    } on ConfigException catch (e) {
      line(false, '${GuardConfig.fileName}: $e');
    }
    if (!argResults!.flag('offline')) {
      final pub = env.pub();
      try {
        await pub.metadata('path');
        line(true, 'pub.dev is reachable');
      } on PubApiException catch (e) {
        line(false, 'pub.dev: $e. Use --offline');
      } finally {
        pub.close();
      }
    }
    line(
      !Policy.isStale(env.now()),
      'Store policy data checked on '
      '${Policy.verifiedOn.toIso8601String().substring(0, 10)}',
    );
    return project == null ? ExitCodes.noProject : ExitCodes.success;
  }
}

class _VersionCommand extends _Command {
  _VersionCommand(super.env);

  @override
  String get name => 'version';

  @override
  String get description => 'Print the version.';

  @override
  Future<int> run() async {
    env.out.writeln('flutter_guard $packageVersion');
    return ExitCodes.success;
  }
}
