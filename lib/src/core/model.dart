/// The core value types shared by rules, the engine and the reporters.
library;

/// How serious a finding is. Declared from most to least serious.
enum Severity {
  /// Exploitable or release-blocking right now.
  critical,

  /// Very likely to cause a security problem or a rejected or broken release.
  high,

  /// Should be fixed, but rarely blocks a release on its own.
  medium,

  /// Hygiene or polish.
  low,

  /// Context only. Never affects the score or the exit code.
  info;

  /// Whether this severity is at least as serious as [other].
  bool atLeast(Severity other) => index <= other.index;

  /// Parses a severity name, or returns null when it is not one.
  static Severity? tryParse(String value) => values.asNameMap()[value];
}

/// How sure a rule is that a finding is a true positive.
enum Confidence {
  /// Read directly from structured configuration.
  high,

  /// A strong heuristic.
  medium,

  /// A hint that needs a human look.
  low,
}

/// The score category a rule contributes to.
enum AuditCategory {
  /// Secrets, transport security, data exposure.
  security('Security'),

  /// Packages and the lockfile.
  dependencies('Dependencies'),

  /// Project and environment configuration.
  configuration('Configuration'),

  /// Source hygiene.
  codeQuality('Code quality'),

  /// Tests and coverage.
  testing('Testing'),

  /// Per-platform correctness.
  platform('Platform readiness'),

  /// Things that block or embarrass a store release.
  release('Release readiness');

  const AuditCategory(this.label);

  /// Human-readable name.
  final String label;
}

/// A group of rules that can be switched on or off together.
enum AuditModule {
  /// Secrets, transport, WebViews, logging.
  security('security'),

  /// Firebase rules and configuration.
  firebase('firebase'),

  /// Packages, advisories, licences.
  dependencies('dependencies'),

  /// Android, iOS, web and desktop configuration.
  platform('platform'),

  /// Source hygiene and tests.
  codeQuality('code_quality'),

  /// Version, identity and store-facing checks.
  releaseReadiness('release_readiness'),

  /// Rules declared in the project configuration or added in code.
  custom('custom');

  const AuditModule(this.configKey);

  /// Key used under `audit:` in the configuration file.
  final String configKey;
}

/// A Flutter target platform.
enum AuditPlatform {
  /// Android.
  android('Android'),

  /// iOS.
  ios('iOS'),

  /// Web.
  web('Web'),

  /// Windows.
  windows('Windows'),

  /// macOS.
  macos('macOS'),

  /// Linux.
  linux('Linux');

  const AuditPlatform(this.label);

  /// Human-readable name.
  final String label;
}

/// What happened when a rule ran.
enum CheckStatus {
  /// The rule ran and found nothing.
  passed,

  /// The rule ran and produced findings.
  failed,

  /// The rule could not run here, for example because the audit is offline.
  skipped,

  /// Local files cannot answer the question. A person has to check.
  manual,

  /// The rule does not apply to this project.
  notApplicable,

  /// The rule crashed. This is a bug in the tool or malformed input.
  error,
}

/// Static description of a rule. This is also the source of the rule docs.
class RuleInfo {
  /// Creates a rule description.
  const RuleInfo({
    required this.id,
    required this.title,
    required this.module,
    required this.category,
    required this.severity,
    required this.why,
    required this.fix,
    this.confidence = Confidence.high,
    this.falsePositives = '',
    this.references = const [],
    this.platform,
    this.needsNetwork = false,
    this.needsTools = false,
  });

  /// Stable identifier, for example `FPG-SEC-001`.
  final String id;

  /// Short title, phrased as the problem.
  final String title;

  /// The module this rule belongs to.
  final AuditModule module;

  /// The score category this rule feeds.
  final AuditCategory category;

  /// Default severity. A rule may report individual findings differently.
  final Severity severity;

  /// Default confidence.
  final Confidence confidence;

  /// Why the problem matters.
  final String why;

  /// How to fix it.
  final String fix;

  /// Known ways this rule can be wrong.
  final String falsePositives;

  /// Primary sources.
  final List<String> references;

  /// The platform the rule is limited to, if any.
  final AuditPlatform? platform;

  /// Whether the rule talks to pub.dev.
  final bool needsNetwork;

  /// Whether the rule runs the Dart SDK against the project (opt-in).
  final bool needsTools;

  /// Whether findings are heuristic rather than read from structured data.
  bool get heuristic => confidence != Confidence.high;

  /// JSON form used by reports and the documentation site.
  Map<String, Object?> toJson() => {
    'id': id,
    'title': title,
    'module': module.configKey,
    'category': category.name,
    'severity': severity.name,
    'confidence': confidence.name,
    'heuristic': heuristic,
    'platform': platform?.name,
    'needsNetwork': needsNetwork,
    'needsTools': needsTools,
    'why': why,
    'fix': fix,
    'falsePositives': falsePositives,
    'references': references,
  };
}

/// Why a finding does not count against the project.
class Suppression {
  /// Creates a suppression record.
  const Suppression({required this.kind, required this.reason, this.expires});

  /// `config`, `inline` or `baseline`.
  final String kind;

  /// The documented reason.
  final String reason;

  /// Last day the suppression is valid, if it expires.
  final DateTime? expires;
}

/// One problem at one place.
class Finding {
  /// Creates a finding.
  Finding({
    required this.rule,
    required this.severity,
    required this.confidence,
    required this.message,
    required this.fix,
    required this.fingerprint,
    this.path,
    this.line,
    this.suppression,
  });

  /// The rule that produced it.
  final RuleInfo rule;

  /// Severity of this finding.
  final Severity severity;

  /// Confidence in this finding.
  final Confidence confidence;

  /// What is wrong, specifically. Never contains a secret value.
  final String message;

  /// How to fix it.
  final String fix;

  /// Project-relative path with forward slashes.
  final String? path;

  /// 1-based line number.
  final int? line;

  /// Stable identity used by baselines and SARIF. Independent of line numbers.
  final String fingerprint;

  /// Set when the finding is suppressed.
  Suppression? suppression;

  /// Whether the finding counts towards the score and exit code.
  bool get active => suppression == null;

  /// `path:line`, `path` or an empty string.
  String get location =>
      path == null ? '' : (line == null ? path! : '$path:$line');
}

/// The outcome of one rule.
class CheckResult {
  /// Creates a check result.
  const CheckResult({
    required this.rule,
    required this.status,
    this.findings = const [],
    this.note,
  });

  /// The rule.
  final RuleInfo rule;

  /// What happened.
  final CheckStatus status;

  /// Findings, including suppressed ones.
  final List<Finding> findings;

  /// Why the check was skipped, needs a person, or failed.
  final String? note;
}

/// Something only a person with store or console access can confirm.
class ManualCheck {
  /// Creates a manual check.
  const ManualCheck(this.title, this.detail, {this.url});

  /// What to confirm.
  final String title;

  /// Why the tool cannot confirm it.
  final String detail;

  /// Where to look.
  final String? url;
}
