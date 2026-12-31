/// The rule interface.
library;

import 'dart:async';

import '../configuration/config.dart';
import '../dependencies/pub_api.dart';
import 'model.dart';
import 'project.dart';

/// Everything a rule may look at.
class AuditContext {
  /// Creates a context.
  AuditContext({
    required this.project,
    required this.config,
    required this.now,
    this.pub,
    this.platforms,
  });

  /// The project under audit.
  final Project project;

  /// Its configuration.
  final GuardConfig config;

  /// The date the audit runs, injected so that tests are deterministic.
  final DateTime now;

  /// pub.dev client, or null when offline.
  final PubApi? pub;

  /// Platforms chosen on the command line, or null for no choice.
  final Set<AuditPlatform>? platforms;
}

/// The body of a rule.
typedef RuleCheck =
    FutureOr<void> Function(AuditContext context, RuleReport report);

/// A rule: a description plus the code that checks it.
///
/// ```dart
/// final noTodoInMain = Rule(
///   const RuleInfo(
///     id: 'ACME-001',
///     title: 'TODO left in main.dart',
///     module: AuditModule.custom,
///     category: AuditCategory.codeQuality,
///     severity: Severity.low,
///     why: 'main.dart is the first file new developers read.',
///     fix: 'Finish the work or open an issue.',
///   ),
///   (context, report) {
///     final main = context.project.dart('lib/main.dart');
///     if (main == null) return report.notApplicable();
///     final at = main.comments.indexOf('TODO');
///     if (at >= 0) {
///       report.add('Unfinished work', path: 'lib/main.dart', line: main.lineAt(at));
///     }
///   },
/// );
/// ```
class Rule {
  /// Creates a rule.
  const Rule(this.info, this.check);

  /// Description.
  final RuleInfo info;

  /// Implementation.
  final RuleCheck check;
}

/// A finding before fingerprints and suppressions are applied.
class RawFinding {
  /// Creates a raw finding.
  const RawFinding({
    required this.message,
    required this.key,
    this.path,
    this.line,
    this.severity,
    this.confidence,
    this.fix,
  });

  /// What is wrong.
  final String message;

  /// Stable identity within the rule and file. Must not contain a secret.
  final String key;

  /// Project-relative path.
  final String? path;

  /// 1-based line.
  final int? line;

  /// Overrides the rule severity.
  final Severity? severity;

  /// Overrides the rule confidence.
  final Confidence? confidence;

  /// Overrides the rule fix.
  final String? fix;
}

/// Ends a rule that has reached [RuleReport.maxFindings].
class TooManyFindings implements Exception {
  /// Creates the signal.
  const TooManyFindings();
}

/// Collects what a rule has to say. A rule that says nothing has passed.
class RuleReport {
  /// A rule stops after this many findings. Hostile or generated input can
  /// otherwise produce millions.
  static const maxFindings = 1000;

  /// Findings so far.
  final findings = <RawFinding>[];

  /// Final status.
  CheckStatus status = CheckStatus.passed;

  /// Explanation for a status other than passed.
  String? note;

  /// Reports a problem.
  ///
  /// [key] identifies the finding across runs and defaults to [message]. Pass
  /// one when the message contains numbers that change, and never put a secret
  /// in it.
  void add(
    String message, {
    String? path,
    int? line,
    String? key,
    Severity? severity,
    Confidence? confidence,
    String? fix,
  }) {
    if (findings.length >= maxFindings) throw const TooManyFindings();
    status = CheckStatus.failed;
    findings.add(
      RawFinding(
        message: message,
        key: key ?? message,
        path: path,
        line: line,
        severity: severity,
        confidence: confidence,
        fix: fix,
      ),
    );
  }

  /// The rule could not run.
  void skip(String reason) => _set(CheckStatus.skipped, reason);

  /// Local files cannot answer the question.
  void manual(String reason) => _set(CheckStatus.manual, reason);

  /// The rule does not apply here.
  void notApplicable([String? reason]) =>
      _set(CheckStatus.notApplicable, reason);

  void _set(CheckStatus value, String? reason) {
    note = reason;
    if (findings.isEmpty) status = value;
  }
}
