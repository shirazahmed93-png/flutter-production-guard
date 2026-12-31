/// Runs rules and assembles the result.
library;

import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart';

import '../configuration/config.dart';
import '../rules/manual_checks.dart';
import '../version.dart';
import 'baseline.dart';
import 'model.dart';
import 'policy.dart';
import 'project.dart';
import 'redact.dart';
import 'rule.dart';
import 'score.dart';

/// Which rules to run.
class RuleSelection {
  /// Creates a selection. Null means no restriction.
  const RuleSelection({this.modules, this.platforms, this.ids});

  /// Modules to run.
  final Set<AuditModule>? modules;

  /// Platforms to run platform-specific rules for.
  final Set<AuditPlatform>? platforms;

  /// Specific rule IDs.
  final Set<String>? ids;

  /// Whether the selection leaves anything out.
  bool get isPartial => modules != null || platforms != null || ids != null;
}

/// The complete outcome of an audit.
class AuditResult {
  /// Creates a result.
  AuditResult({
    required this.projectName,
    required this.projectVersion,
    required this.kind,
    required this.platforms,
    required this.checks,
    required this.manualChecks,
    required this.notes,
    required this.startedAt,
    required this.elapsed,
    required this.offline,
    required this.partial,
    required this.licenses,
    required this.filesScanned,
  });

  /// Package name.
  final String projectName;

  /// Version from the pubspec.
  final String? projectVersion;

  /// Project kind.
  final ProjectKind kind;

  /// Platforms audited.
  final Set<AuditPlatform> platforms;

  /// Every rule outcome.
  final List<CheckResult> checks;

  /// Things only a person can confirm.
  final List<ManualCheck> manualChecks;

  /// Limits of this run that the reader should know about.
  final List<String> notes;

  /// Start time.
  final DateTime startedAt;

  /// Duration.
  final Duration elapsed;

  /// Whether online checks were off.
  final bool offline;

  /// Whether only some rules were selected.
  final bool partial;

  /// Package name to detected licence.
  final Map<String, String> licenses;

  /// Number of files listed.
  final int filesScanned;

  /// Tool version.
  String get toolVersion => packageVersion;

  /// Score.
  late final Scorecard score = Scorecard.of(checks);

  /// Every finding, most serious first.
  late final List<Finding> findings = [for (final c in checks) ...c.findings]
    ..sort((a, b) {
      final bySeverity = a.severity.index.compareTo(b.severity.index);
      if (bySeverity != 0) return bySeverity;
      final byConfidence = a.confidence.index.compareTo(b.confidence.index);
      if (byConfidence != 0) return byConfidence;
      final byRule = a.rule.id.compareTo(b.rule.id);
      if (byRule != 0) return byRule;
      final byPath = (a.path ?? '').compareTo(b.path ?? '');
      return byPath != 0 ? byPath : (a.line ?? 0).compareTo(b.line ?? 0);
    });

  /// Findings that count.
  late final List<Finding> active = [
    for (final f in findings)
      if (f.active) f,
  ];

  /// Number of active findings per severity.
  late final Map<Severity, int> counts = {
    for (final s in Severity.values)
      s: active.where((f) => f.severity == s).length,
  };

  /// Checks with [status].
  List<CheckResult> withStatus(CheckStatus status) => [
    for (final c in checks)
      if (c.status == status) c,
  ];
}

/// Rule execution engine.
class AuditEngine {
  /// Creates an engine.
  AuditEngine(this.rules);

  /// Available rules.
  final List<Rule> rules;

  /// Runs the selected rules against [context].
  Future<AuditResult> run(
    AuditContext context, {
    RuleSelection selection = const RuleSelection(),
    Baseline? baseline,
    bool runTools = false,
    void Function(int done, int total, RuleInfo next)? onProgress,
  }) async {
    final watch = Stopwatch()..start();
    final project = context.project;
    final config = context.config;
    final wanted = selection.platforms ?? config.platforms;
    final platforms = {
      for (final p in project.platforms)
        if (wanted == null || wanted.contains(p)) p,
    };

    final selected = [
      for (final r in rules)
        if (selection.ids?.contains(r.info.id) ??
            (selection.modules?.contains(r.info.module) ?? true))
          r,
    ];

    final results = <CheckResult>[];
    for (final (index, rule) in selected.indexed) {
      onProgress?.call(index, selected.length, rule.info);
      results.add(
        await _runOne(rule, context, platforms, selection, runTools, baseline),
      );
    }

    final notes = <String>[
      if (Policy.isStale(context.now))
        'Store policy data was last checked on '
            '${Policy.verifiedOn.toIso8601String().substring(0, 10)}. '
            'Update flutter_production_guard before relying on it.',
      if (!project.git.available)
        'This is not a git repository (or git is not installed), so the audit '
            'cannot tell committed files from ignored ones.',
      if (project.packages == null && project.kind != ProjectKind.dart)
        'Run "flutter pub get" first. Without it, plugin permissions, iOS '
            'usage descriptions and licences cannot be checked.',
      if (project.oversized.isNotEmpty)
        '${project.oversized.length} text file(s) over 1 MB were not scanned: '
            '${Redactor.clean(project.oversized.take(3).join(', '))}'
            '${project.oversized.length > 3 ? ' and others' : ''}.',
      if (project.unreadable.isNotEmpty)
        '${project.unreadable.length} file(s) could not be read as text and '
            'were not scanned: '
            '${Redactor.clean(project.unreadable.take(3).join(', '))}.',
      if (project.excluded.isNotEmpty)
        'The configuration excludes ${project.excluded.length} file(s) or '
            'folder(s) from every check: '
            '${Redactor.clean(project.excluded.take(3).join(', '))}'
            '${project.excluded.length > 3 ? ' and others' : ''}.',
      if (project.outsidePackages.isNotEmpty)
        'Local packages outside this folder were not scanned: '
            '${Redactor.clean(project.outsidePackages.join(', '))}. '
            'Audit each one with --path.',
      if (project.isApp && wanted == null && platforms.length > 3)
        'All ${platforms.length} platforms were checked. If you do not release '
            'for all of them, list yours under "platforms" in '
            'flutter_guard.yaml or use --platform.',
      if (!project.isApp)
        'This is a ${project.kind == ProjectKind.dart ? 'Dart package' : 'Flutter ${project.kind.name}'}, '
            'not an app, so platform and release checks do not apply.',
    ];

    return AuditResult(
      projectName: Redactor.clean(project.name),
      projectVersion: switch (project.pubspecNode['version']) {
        null => null,
        final v => Redactor.clean('$v').replaceAll('\n', ' '),
      },
      kind: project.kind,
      platforms: platforms,
      checks: results,
      // Choosing a platform narrows this list; it must not hide it.
      manualChecks:
          project.isApp && selection.modules == null && selection.ids == null
          ? manualChecksFor(project, platforms)
          : const [],
      notes: notes,
      startedAt: context.now,
      elapsed: watch.elapsed,
      offline: context.pub == null,
      partial: selection.isPartial || config.modules.containsValue(false),
      licenses: licenseInventory[project] ?? const {},
      filesScanned: project.files.length,
    );
  }

  Future<CheckResult> _runOne(
    Rule rule,
    AuditContext context,
    Set<AuditPlatform> platforms,
    RuleSelection selection,
    bool runTools,
    Baseline? baseline,
  ) async {
    final info = rule.info;
    final config = context.config;
    CheckResult end(CheckStatus status, String note) =>
        CheckResult(rule: info, status: status, note: note);

    final hasOverride = config.ruleOverrides.containsKey(info.id);
    final override = config.ruleOverrides[info.id];
    if (hasOverride && override == null) {
      return end(CheckStatus.skipped, 'Switched off in flutter_guard.yaml');
    }
    if (!config.enabled(info.module) && selection.ids == null) {
      return end(
        CheckStatus.skipped,
        'Module "${info.module.configKey}" is off in flutter_guard.yaml',
      );
    }
    if (info.platform case final AuditPlatform platform) {
      if (!context.project.isApp || !platforms.contains(platform)) {
        return end(
          CheckStatus.notApplicable,
          'No ${platform.label} app in this audit',
        );
      }
    }
    if (info.needsNetwork && context.pub == null) {
      return end(CheckStatus.skipped, 'Needs pub.dev; the audit is offline');
    }
    if (info.needsTools && !runTools) {
      return end(CheckStatus.skipped, 'Opt in with --run-tools');
    }

    final report = RuleReport();
    try {
      await rule.check(context, report);
    } on TooManyFindings {
      report.note = 'Stopped after ${RuleReport.maxFindings} findings';
    } on FormatException catch (e) {
      // Findings made before the failure are kept.
      report
        ..status = CheckStatus.error
        ..note = 'Could not parse a project file: ${e.message}';
    } on Object catch (e) {
      // The message could quote project content, so only the type is shown.
      report
        ..status = CheckStatus.error
        ..note = 'The check failed with ${e.runtimeType}';
    }

    final seen = <String, int>{};
    final findings = <Finding>[];
    for (final raw in report.findings) {
      final identity = '${info.id}|${raw.path ?? ''}|${raw.key}';
      final n = seen[identity] = (seen[identity] ?? 0) + 1;
      findings.add(
        Finding(
          rule: info,
          severity: override ?? raw.severity ?? info.severity,
          confidence: raw.confidence ?? info.confidence,
          message: Redactor.clean(raw.message),
          fix: Redactor.clean(raw.fix ?? info.fix),
          path: raw.path == null ? null : Redactor.clean(raw.path!),
          line: raw.line,
          fingerprint: sha256
              .convert(utf8.encode('$identity|$n'))
              .toString()
              .substring(0, 32),
        ),
      );
    }
    for (final f in findings) {
      f.suppression =
          _fromConfig(f, config, context.now) ??
          _inline(f, context.project) ??
          baseline?.suppressionFor(f);
    }
    return CheckResult(
      rule: info,
      status: report.status,
      findings: findings,
      note: report.note == null ? null : Redactor.clean(report.note!),
    );
  }

  Suppression? _fromConfig(Finding f, GuardConfig config, DateTime now) {
    for (final entry in config.ignore) {
      if (entry.matches(f) && !entry.expiredAt(now)) {
        return Suppression(
          kind: 'config',
          reason: Redactor.clean(entry.reason),
          expires: entry.expires,
        );
      }
    }
    return null;
  }

  static final _inlineIgnore = RegExp(
    r'flutter_guard:ignore\s+([A-Z][A-Z0-9-]+)\s+--\s+(\S.{4,})',
  );

  Suppression? _inline(Finding f, Project project) {
    if (f.path == null || f.line == null) return null;
    final lines = project.lines(f.path!);
    for (final index in [f.line! - 1, f.line! - 2]) {
      if (index < 0 || index >= lines.length) continue;
      final m = _inlineIgnore.firstMatch(lines[index]);
      if (m != null && m[1] == f.rule.id) {
        final reason = m[2]!.replaceFirst(RegExp(r'\s*(-->|\*/)\s*$'), '');
        return Suppression(kind: 'inline', reason: Redactor.clean(reason));
      }
    }
    return null;
  }
}

/// Licences found by the licence rule, attached to the project they belong to.
final licenseInventory = Expando<Map<String, String>>();
