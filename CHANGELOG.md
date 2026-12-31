# Changelog

This project follows [Semantic Versioning](https://semver.org). The command
line, exit codes, rule IDs, `flutter_guard.yaml`, the JSON report and the
exported Dart API are covered. Before 1.0.0, a minor version may change them;
such changes are marked **Breaking**.

New or stricter rules can make a passing audit fail. They arrive in minor
versions and are always listed here.

## 0.1.0

First release.

- 87 rules for secrets, Firebase, packages, Android, iOS, web, desktop, code
  quality, tests and release readiness.
- Terminal, HTML, JSON, Markdown and SARIF reports.
- `flutter_guard.yaml` with required reasons and expiry dates for accepted
  findings, baselines, and custom pattern rules.
- A GitHub Action and example workflows.
- A Dart API for rules written in code.
