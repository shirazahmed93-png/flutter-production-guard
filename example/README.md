# Examples

Audit the project in the current directory:

```sh
dart pub global activate flutter_production_guard
flutter_guard audit
```

| File | Shows |
| --- | --- |
| [`flutter_guard.yaml`](flutter_guard.yaml) | Every configuration key |
| [`custom_rules.dart`](custom_rules.dart) | A rule written in Dart |
| [`workflows/pull_request.yml`](workflows/pull_request.yml) | Audit pull requests, with code scanning and an HTML report |
| [`workflows/release_gate.yml`](workflows/release_gate.yml) | Block a release that is not ready |
| [`workflows/nightly_dependencies.yml`](workflows/nightly_dependencies.yml) | Check for new advisories every day |
