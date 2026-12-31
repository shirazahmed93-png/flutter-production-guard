/// Local-first production readiness auditor for Flutter apps.
///
/// Most people use the `flutter_guard` command. This library is for adding
/// rules written in Dart, or for running audits from your own tools.
///
/// The API follows semantic versioning. Anything under `src/` that is not
/// exported here can change at any time.
library;

export 'src/cli/runner.dart' show CliEnvironment, ExitCodes, runFlutterGuard;
export 'src/configuration/config.dart'
    show ConfigException, CustomRule, GuardConfig, IgnoreEntry;
export 'src/core/engine.dart' show AuditEngine, AuditResult, RuleSelection;
export 'src/core/model.dart';
export 'src/core/project.dart'
    show
        GitInfo,
        GitState,
        LockedPackage,
        Project,
        ProjectException,
        ProjectKind,
        ResolvedPackage;
export 'src/core/rule.dart';
export 'src/core/score.dart' show CategoryScore, Scorecard;
export 'src/parsers/dart_source.dart' show DartSource, DartString;
export 'src/reporting/html_report.dart' show htmlReport;
export 'src/reporting/json_report.dart' show jsonReport, sarifReport;
export 'src/reporting/markdown_report.dart' show markdownReport;
export 'src/rules/registry.dart' show builtInRules;
