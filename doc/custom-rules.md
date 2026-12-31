# Custom rules

## A pattern in the configuration

```yaml
custom_rules:
  - id: ACME-001
    title: Legacy API client
    pattern: 'LegacyClient\('
    files: lib/**.dart
    severity: medium
    message: LegacyClient is being removed
    fix: Use ApiClient from lib/api/client.dart
```

IDs look like `ACME-001` and cannot start with `FPG-`. The pattern is a Dart regular expression with multi-line anchors. It runs for at most 10 seconds, then the rule is reported as skipped.

## A rule in Dart

Create a small package that depends on `flutter_production_guard`, and give it an executable:

```dart
Future<void> main(List<String> arguments) async {
  exitCode = await runFlutterGuard(
    arguments,
    environment: CliEnvironment(extraRules: [myRule]),
  );
}
```

[`example/custom_rules.dart`](../example/custom_rules.dart) is complete. Your rule gets the project, its configuration and the clock. `Project.dart(path)` separates code from strings and comments.

A rule that calls `report.add` has findings, one that calls `report.skip` or `report.manual` has no verdict, and one that does neither has passed.

The tool does not load plugins from the audited project. That would let any repository run code on the machine that checks it.
