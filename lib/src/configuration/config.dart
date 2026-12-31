/// The `flutter_guard.yaml` configuration format.
library;

import 'package:glob/glob.dart';
import 'package:path/path.dart' as p;
import 'package:yaml/yaml.dart';

import '../core/model.dart';

/// Thrown when the configuration is invalid.
class ConfigException implements Exception {
  /// Creates an exception.
  const ConfigException(this.message, {this.line});

  /// What is wrong.
  final String message;

  /// 1-based line, if known.
  final int? line;

  @override
  String toString() =>
      line == null ? message : 'flutter_guard.yaml:$line: $message';
}

/// A documented decision to accept a finding.
class IgnoreEntry {
  /// Creates an entry.
  IgnoreEntry({
    required this.rule,
    required this.reason,
    required this.line,
    this.path,
    this.expires,
  }) : _glob = path == null
           ? null
           : Glob(path, context: p.posix, recursive: true);

  /// Rule ID.
  final String rule;

  /// Why the finding is accepted. Required.
  final String reason;

  /// Glob the entry is limited to.
  final String? path;

  /// Last day the entry applies.
  final DateTime? expires;

  /// Line in the configuration file.
  final int line;

  final Glob? _glob;

  /// Whether the entry covers [finding].
  bool matches(Finding finding) =>
      finding.rule.id == rule &&
      (_glob == null || (finding.path != null && _glob.matches(finding.path!)));

  /// Whether the entry has expired at [now].
  bool expiredAt(DateTime now) =>
      expires != null &&
      DateTime.utc(now.year, now.month, now.day).isAfter(expires!);
}

/// A pattern rule declared in configuration.
class CustomRule {
  /// Creates a custom rule.
  const CustomRule({
    required this.id,
    required this.title,
    required this.pattern,
    required this.files,
    required this.severity,
    required this.message,
    required this.fix,
  });

  /// Rule ID chosen by the project.
  final String id;

  /// Title.
  final String title;

  /// Regular expression source.
  final String pattern;

  /// Glob of files to search.
  final String files;

  /// Severity.
  final Severity severity;

  /// Finding message.
  final String message;

  /// Remediation.
  final String fix;
}

/// Audit configuration.
class GuardConfig {
  /// Creates a configuration.
  const GuardConfig({
    this.modules = const {},
    this.platforms,
    this.failOn = Severity.high,
    this.minScore,
    this.exclude = defaultExclude,
    this.ignore = const [],
    this.ruleOverrides = const {},
    this.customRules = const [],
    this.formats = const ['terminal'],
    this.outputDirectory = 'build/flutter_guard',
    this.maxFileLines = 800,
    this.minCoverage,
    this.found = false,
  });

  /// Files that are always excluded unless the project says otherwise.
  static const defaultExclude = ['build/**', '.dart_tool/**'];

  /// Default file name.
  static const fileName = 'flutter_guard.yaml';

  /// Report formats.
  static const allFormats = ['terminal', 'json', 'html', 'markdown', 'sarif'];

  /// Explicitly enabled or disabled modules. Missing means enabled.
  final Map<AuditModule, bool> modules;

  /// Platforms to audit, or null for every platform in the project.
  final Set<AuditPlatform>? platforms;

  /// Lowest severity that fails the audit. Null never fails.
  final Severity? failOn;

  /// Lowest acceptable score.
  final int? minScore;

  /// Globs to leave out.
  final List<String> exclude;

  /// Accepted findings.
  final List<IgnoreEntry> ignore;

  /// Rule ID to severity. A null value switches the rule off.
  final Map<String, Severity?> ruleOverrides;

  /// Pattern rules.
  final List<CustomRule> customRules;

  /// Report formats to produce.
  final List<String> formats;

  /// Where report files go, relative to the project.
  final String outputDirectory;

  /// Line count above which a file is reported as oversized.
  final int maxFileLines;

  /// Lowest acceptable line coverage in percent.
  final int? minCoverage;

  /// Whether a configuration file was read.
  final bool found;

  /// Whether [module] is enabled.
  bool enabled(AuditModule module) => modules[module] ?? true;

  /// Parses configuration text.
  static GuardConfig parse(String text) {
    final YamlNode node;
    try {
      node = loadYamlNode(text);
    } on YamlException catch (e) {
      throw ConfigException(
        'Not valid YAML: ${e.message}',
        line: e.span == null ? null : e.span!.start.line + 1,
      );
    }
    if (node is YamlScalar && node.value == null) {
      return const GuardConfig(found: true);
    }
    final root = _Reader(_map(node, 'The configuration'), 'the configuration');
    root.allow(const {
      'version',
      'audit',
      'platforms',
      'severity_threshold',
      'min_score',
      'exclude',
      'ignore',
      'rules',
      'custom_rules',
      'report',
      'code_quality',
    });

    final version = root.get('version');
    if (version == null) {
      throw const ConfigException('Missing "version: 1".', line: 1);
    }
    if (version.value != 1) {
      throw ConfigException(
        'Unsupported version "${version.value}". This release reads version 1.',
        line: _line(version),
      );
    }

    final modules = <AuditModule, bool>{};
    if (root.child('audit') case final _Reader audit) {
      audit.allow({
        for (final m in AuditModule.values)
          if (m != AuditModule.custom) m.configKey,
      });
      for (final m in AuditModule.values) {
        final value = audit.bool_(m.configKey);
        if (value != null) modules[m] = value;
      }
    }

    Set<AuditPlatform>? platforms;
    if (root.strings('platforms') case final List<(String, int)> list) {
      platforms = {
        for (final (name, line) in list)
          AuditPlatform.values.asNameMap()[name] ??
              (throw ConfigException(
                'Unknown platform "$name". Use one of: '
                '${AuditPlatform.values.map((e) => e.name).join(', ')}.',
                line: line,
              )),
      };
    }

    final threshold = root.string('severity_threshold');
    final failOn = threshold == null
        ? Severity.high
        : threshold == 'none'
        ? null
        : _severity(threshold, _line(root.get('severity_threshold')!));

    final report = root.child('report')
      ?..allow(const {'formats', 'output_directory'});
    final formats = report?.strings('formats');
    for (final (f, line) in formats ?? const <(String, int)>[]) {
      if (!allFormats.contains(f)) {
        throw ConfigException(
          'Unknown report format "$f". Use one of: ${allFormats.join(', ')}.',
          line: line,
        );
      }
    }
    final output = report?.string('output_directory');
    if (output != null &&
        (p.posix.isAbsolute(output) ||
            p.windows.isAbsolute(output) ||
            p.posix.normalize(output.replaceAll(r'\', '/')).startsWith('..'))) {
      throw ConfigException(
        '"output_directory" must stay inside the project.',
        line: _line(report!.get('output_directory')!),
      );
    }

    if (output != null &&
        const {
          'lib', 'bin', 'test', 'integration_test', 'assets', 'android', //
          'ios', 'web', 'windows', 'macos', 'linux', '.git', '.github',
        }.contains(p.posix.split(p.posix.normalize(output)).first)) {
      throw ConfigException(
        '"output_directory" must not be a source folder. Try build/reports.',
        line: _line(report!.get('output_directory')!),
      );
    }

    final quality = root.child('code_quality')
      ?..allow(const {'max_file_lines', 'min_coverage'});

    final overrides = <String, Severity?>{};
    if (root.get('rules') case final YamlNode rulesNode) {
      for (final e in _map(rulesNode, '"rules"').nodes.entries) {
        final id = '${(e.key as YamlNode).value}';
        final value = '${e.value.value}';
        // YAML 1.1 readers turn `off` into false.
        overrides[id] = value == 'off' || value == 'false'
            ? null
            : _severity(value, _line(e.value), extra: ', off');
      }
    }

    return GuardConfig(
      found: true,
      modules: modules,
      platforms: platforms,
      failOn: failOn,
      minScore: root.int_('min_score', max: 100),
      exclude: [
        ...defaultExclude,
        for (final (g, line)
            in root.strings('exclude') ?? const <(String, int)>[])
          _checkedGlob(g, line),
      ],
      ignore: [for (final item in root.list('ignore')) _ignore(item)],
      ruleOverrides: overrides,
      customRules: [
        for (final item in root.list('custom_rules')) _custom(item),
      ],
      formats: formats == null
          ? const ['terminal']
          : [for (final (f, _) in formats) f],
      outputDirectory: output ?? 'build/flutter_guard',
      maxFileLines: quality?.int_('max_file_lines') ?? 800,
      minCoverage: quality?.int_('min_coverage', max: 100),
    );
  }

  static String _checkedGlob(String pattern, int line) {
    if (pattern.contains(r'\')) {
      throw ConfigException(
        'Use forward slashes in "$pattern", also on Windows.',
        line: line,
      );
    }
    try {
      Glob(pattern, context: p.posix, recursive: true);
      return pattern;
    } on FormatException {
      throw ConfigException('Invalid glob "$pattern".', line: line);
    }
  }

  static IgnoreEntry _ignore(YamlNode node) {
    final r = _Reader(_map(node, 'An "ignore" entry'), 'an "ignore" entry')
      ..allow(const {'rule', 'path', 'reason', 'expires'});
    final line = _line(node);
    final rule = r.string('rule');
    final reason = r.string('reason');
    if (rule == null) {
      throw ConfigException('Every "ignore" entry needs a "rule".', line: line);
    }
    if (reason == null || reason.trim().length < 5) {
      throw ConfigException(
        'The "ignore" entry for $rule needs a "reason" that explains it.',
        line: line,
      );
    }
    final expiresText = r.string('expires');
    DateTime? expires;
    if (expiresText != null) {
      final d = DateTime.tryParse(expiresText);
      if (d == null) {
        throw ConfigException(
          '"expires" must be a date such as 2027-03-31.',
          line: line,
        );
      }
      expires = DateTime.utc(d.year, d.month, d.day);
    }
    final path = r.string('path');
    if (path != null) _checkedGlob(path, line);
    return IgnoreEntry(
      rule: rule,
      reason: reason,
      line: line,
      path: path,
      expires: expires,
    );
  }

  static CustomRule _custom(YamlNode node) {
    final r = _Reader(_map(node, 'A custom rule'), 'a custom rule')
      ..allow(const {
        'id',
        'title',
        'pattern',
        'files',
        'severity',
        'message',
        'fix',
      });
    final line = _line(node);
    String need(String key) =>
        r.string(key) ??
        (throw ConfigException('A custom rule needs "$key".', line: line));
    final id = need('id');
    if (!RegExp(r'^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$').hasMatch(id) ||
        id.startsWith('FPG-')) {
      throw ConfigException(
        'Custom rule IDs look like ACME-001 and must not start with FPG-.',
        line: line,
      );
    }
    final pattern = need('pattern');
    try {
      RegExp(pattern);
    } on FormatException catch (e) {
      throw ConfigException('Invalid pattern in $id: ${e.message}', line: line);
    }
    final title = need('title');
    final severity = r.string('severity');
    return CustomRule(
      id: id,
      title: title,
      pattern: pattern,
      files: _checkedGlob(r.string('files') ?? 'lib/**.dart', line),
      severity: severity == null ? Severity.medium : _severity(severity, line),
      message: r.string('message') ?? title,
      fix: r.string('fix') ?? 'See your project guidelines.',
    );
  }

  static Severity _severity(String value, int line, {String extra = ''}) =>
      Severity.tryParse(value) ??
      (throw ConfigException(
        'Unknown severity "$value". Use one of: '
        '${Severity.values.map((e) => e.name).join(', ')}$extra.',
        line: line,
      ));
}

int _line(YamlNode node) => node.span.start.line + 1;

YamlMap _map(YamlNode node, String what) => node is YamlMap
    ? node
    : throw ConfigException('$what must be a mapping.', line: _line(node));

class _Reader {
  _Reader(this.map, this.what);

  final YamlMap map;
  final String what;

  void allow(Set<String> keys) {
    for (final k in map.nodes.keys.cast<YamlNode>()) {
      if (!keys.contains(k.value)) {
        throw ConfigException(
          'Unknown key "${k.value}" in $what. Known keys: ${keys.join(', ')}.',
          line: _line(k),
        );
      }
    }
  }

  YamlNode? get(String key) {
    final node = map.nodes[key];
    return node == null || node.value == null ? null : node;
  }

  _Reader? child(String key) {
    final node = get(key);
    return node == null ? null : _Reader(_map(node, '"$key"'), '"$key"');
  }

  String? string(String key) {
    final node = get(key);
    if (node == null) return null;
    if (node is! YamlScalar) {
      throw ConfigException(
        '"$key" must be a single value.',
        line: _line(node),
      );
    }
    return '${node.value}';
  }

  bool? bool_(String key) {
    final node = get(key);
    if (node == null) return null;
    final v = node.value;
    if (v is bool) return v;
    throw ConfigException('"$key" must be true or false.', line: _line(node));
  }

  int? int_(String key, {int? max}) {
    final node = get(key);
    if (node == null) return null;
    final v = node.value;
    if (v is int && v >= 0 && (max == null || v <= max)) return v;
    throw ConfigException(
      '"$key" must be a whole number${max == null ? '' : ' from 0 to $max'}.',
      line: _line(node),
    );
  }

  List<YamlNode> list(String key) {
    final node = get(key);
    if (node == null) return const [];
    if (node is! YamlList) {
      throw ConfigException('"$key" must be a list.', line: _line(node));
    }
    return node.nodes;
  }

  List<(String, int)>? strings(String key) => get(key) == null
      ? null
      : [for (final n in list(key)) ('${n.value}', _line(n))];
}
