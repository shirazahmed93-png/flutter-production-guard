# Impact

This file records what can be shown, and nothing else. Every number has a source and a date.

## The problem

A Flutter app can work perfectly in debug and still fail in review or leak data in production. The causes are spread over Gradle files, XML manifests, property lists, Firebase rules, the lockfile and plugins' native code, and the Dart analyzer looks at none of them.

## Existing tools

Compared on 31 December 2026 from their pub.dev pages. The pages may leave features out, so "not mentioned" does not mean "missing".

| | This project | flutter_auditor 1.4.0 | security_doctor 0.8.0 | flutter_guardian 1.0.2 | dart_audit |
| --- | --- | --- | --- | --- | --- |
| Secrets, manifest, ATS | Yes | Yes | Yes | Partly | No |
| Firestore, Storage and RTDB rules | Yes | Not mentioned | Not mentioned | Not mentioned | No |
| Permissions and usage descriptions traced to plugins, without a build | Yes | Not mentioned | Not mentioned | Not mentioned | No |
| Vulnerability advisories | Yes | Not mentioned | In a sibling package | Not mentioned | Yes |
| Lists what it could not verify | Yes | Not mentioned | Not mentioned | Not mentioned | Not mentioned |
| Suppressions that expire | Yes | Not mentioned | Not mentioned | Not mentioned | Not mentioned |
| SARIF | Yes | Yes | Yes | Not mentioned | Not mentioned |
| Baseline | Yes | Yes | Yes | Not mentioned | Not mentioned |
| Asset checks | No | Yes | No | Yes | No |
| OWASP MASVS mapping, IDE lints | No | No | Yes | No | No |
| Architecture rules | No | No | No | Yes | No |
| Inspects packages before you add them | No | No | No | No | Yes |

[flutter_build_guard](https://pub.dev/packages/flutter_build_guard) also looks at the merged Android manifest.

## Verified functionality

Every one of the 87 rules has a test in which it must report and one in which it must not. CI runs the suite on Linux, Windows and macOS once the repository is public. Results are on the Actions page.

## Adoption

Not published yet. There is nothing to report.

| Measure | Value | Source | Date |
| --- | --- | --- | --- |
| pub.dev downloads | None: not published | | |
| External contributors | 0 | | |
| Dependent repositories | 0 | | |

## Commitments

- Store policy data checked at least every six months, and within 30 days of an announced change
- First answer to security reports within 7 days
- Breaking changes listed in the changelog
- The project is marked as discontinued if it is no longer maintained ([governance](GOVERNANCE.md))
