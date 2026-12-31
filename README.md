![Flutter Production Guard](https://raw.githubusercontent.com/shirazahmed93-png/flutter-production-guard/main/doc/images/banner.png)

One command that audits a Flutter app before release: leaked secrets, open Firebase rules, permissions your plugins added, vulnerable packages, and Google Play and App Store requirements. It runs on your machine, never edits your code, and tells you what it could not check.

```sh
dart pub global activate flutter_production_guard
cd your_app
flutter pub get
flutter_guard audit
```

![Terminal output of an audit with critical findings](https://raw.githubusercontent.com/shirazahmed93-png/flutter-production-guard/main/doc/images/terminal.png)

## What it finds that is easy to miss

- **Permissions and usage descriptions from plugins.** It reads the manifests and native source of your resolved plugins, without a Gradle or Xcode build, and names the plugin responsible.
- **Things that only break in release.** No `INTERNET` permission outside debug builds, no network entitlement on macOS, `MainActivity` in the wrong package, debug signing.
- **Firebase rules that let everyone in.** Firestore, Storage and Realtime Database rules, including helper functions and test mode with its expiry date.
- **Store limits, with dates.** The Google Play target API level and Cloud Functions runtimes change over time. Each value has an effective date and an official source, and the tool says so when its data gets old.

![Findings that name the plugins which need iOS usage descriptions](https://raw.githubusercontent.com/shirazahmed93-png/flutter-production-guard/main/doc/images/terminal-plugins.png)

There are 87 rules. [Read them all](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/rules.md), or run `flutter_guard rules list`.

## It does not pretend

- Checks that could not run are listed as skipped. They never count as passed or raise the score.
- Questions local files cannot answer, such as whether your *deployed* Firebase rules match the repository, are listed for a person to check.
- Heuristic findings are labelled, with a confidence level and known false positives.
- The score follows a [documented formula](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/scoring.md). It is not a guarantee of security or of store approval.

## Commands

| Command | Does |
| --- | --- |
| `flutter_guard audit` | Audit the project in this directory |
| `flutter_guard audit --security` | One area: also `--firebase`, `--dependencies`, `--quality`, `--release` |
| `flutter_guard audit --platform android` | Limit platform checks |
| `flutter_guard audit --strict` | Also fail on medium findings and skipped checks |
| `flutter_guard audit --offline` | Never contact pub.dev |
| `flutter_guard report --format html` | Write a report: also `json`, `markdown`, `sarif` |
| `flutter_guard baseline` | Accept today's findings, so that only new ones fail |
| `flutter_guard init` | Write a commented `flutter_guard.yaml` |
| `flutter_guard rules explain FPG-FIR-001` | Explain a rule |
| `flutter_guard doctor` | Show what can and cannot be checked here |

If `flutter_guard` is not found, use `dart pub global run flutter_production_guard:flutter_guard`, or [add the pub cache to your PATH](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/troubleshooting.md#command-not-found).

Exit codes: `0` fine, `1` findings at or above the threshold, `2` a check could not run, `64`–`73` usage, configuration or file errors.

## GitHub Actions

```yaml
name: Flutter Production Guard
on: [pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: subosito/flutter-action@v2
        with:
          channel: stable
      - run: flutter pub get
      - uses: shirazahmed93-png/flutter-production-guard@v0.1.0
```

[More workflows](https://github.com/shirazahmed93-png/flutter-production-guard/tree/main/example/workflows): code scanning with SARIF, a release gate, and a daily dependency check.

## Accepting a finding

A reason is required. An expiry date is optional and recommended.

```yaml
# flutter_guard.yaml
version: 1
severity_threshold: high
ignore:
  - rule: FPG-SEC-010
    path: lib/dev/**
    reason: Local device API that has no TLS support
    expires: 2027-06-30
```

Or on the line itself: `// flutter_guard:ignore FPG-SEC-010 -- Local device API`

## Privacy

No account, no telemetry, no upload. By default the tool asks pub.dev about the public packages in your lockfile. Packages from private servers are never looked up, and `--offline` makes no request at all. Secrets are redacted in every output.

Everything in the audited project is treated as untrusted: nothing in it is executed unless you pass `--run-tools`. [Details](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/security-model.md).

## Alternatives

Good tools exist, and some do things this one does not. [flutter_auditor](https://pub.dev/packages/flutter_auditor) also checks assets. [security_doctor](https://pub.dev/packages/security_doctor) maps findings to OWASP MASVS and works in the IDE. [dart_audit](https://pub.dev/packages/dart_audit) inspects packages before you add them. [IMPACT.md](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/IMPACT.md) has the comparison.

## Documentation

[Configuration](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/configuration.md) ·
[Rules](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/rules.md) ·
[Reports](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/reports.md) ·
[CI](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/ci.md) ·
[Custom rules](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/custom-rules.md) ·
[Architecture](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/architecture.md) ·
[Troubleshooting](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/troubleshooting.md) ·
[Contributing](https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/CONTRIBUTING.md)

---

Created and maintained by Shiraz Ahmed, [ZS ProApps](https://zsproapps.in). MIT licence.

This is an independent project. It is not affiliated with, endorsed by or sponsored by Google or the Flutter team. Flutter is a trademark of Google LLC.
