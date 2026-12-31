# Architecture

```mermaid
flowchart LR
  CLI[cli] --> Config[configuration]
  CLI --> Engine[core: engine]
  Engine --> Project[core: project]
  Project --> Parsers[parsers]
  Engine --> Rules[security, firebase, dependencies, platforms, quality, release]
  Rules --> Parsers
  Rules --> Pub[(pub.dev)]
  Engine --> Result[AuditResult]
  Result --> Reports[reporting]
```

| Folder in `lib/src` | Job |
| --- | --- |
| `core` | Value types, project access, rule interface, engine, score, baseline, redaction, dated store policy |
| `parsers` | Dart lexer, and tolerant readers for Gradle, manifests, property lists and Firebase rules |
| `security` … `release` | The rules, one file per topic |
| `rules` | The list of built-in rules, pattern rules, the manual checklist |
| `configuration`, `reporting`, `cli` | As named |

## Decisions

**Plain Dart, no Flutter.** It installs with `dart pub global activate` and starts quickly in CI.

**A rule is data plus a function.** The same `RuleInfo` feeds the terminal, the reports, `doc/rules.md` and the website, so they cannot disagree.

**A verdict is explicit.** Passed, failed, skipped, manual, not applicable and error are different states. A parser that cannot read a file throws `FormatException`, and the engine turns that into an error instead of a pass.

**Own readers instead of the analyzer package.** `package:analyzer` is large and its version often conflicts. The rules only need to tell code from strings and comments. The price is that code rules are heuristics, and they say so.

**Gradle files are read, not run.** Values set by scripts cannot be resolved and become manual checks.

**pub.dev for advisories.** It serves the GitHub Advisory Database, and every Dart developer already contacts it. No second service learns about your dependencies.

**`dart:io` HTTP with its own limiter.** `HttpClient.maxConnectionsPerHost` leaves requests hanging behind an HTTP proxy.
