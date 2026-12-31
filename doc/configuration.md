# Configuration

`flutter_guard init` writes a commented `flutter_guard.yaml` next to your `pubspec.yaml`. Every key is optional except `version`. Unknown keys are an error, so that a typing mistake cannot switch a check off. [`example/flutter_guard.yaml`](../example/flutter_guard.yaml) uses every key.

| Key | Meaning | Default |
| --- | --- | --- |
| `version` | Format version. Must be `1`. | required |
| `audit` | Switch areas on or off: `security`, `firebase`, `dependencies`, `platform`, `code_quality`, `release_readiness` | all on |
| `platforms` | Limit platform checks to these | all found |
| `severity_threshold` | Lowest severity that fails: `critical` … `info`, or `none` | `high` |
| `min_score` | Fail below this score | off |
| `exclude` | Globs to leave out. Shown as a note in every report. | `build/**`, `.dart_tool/**` |
| `ignore` | Accepted findings, see below | none |
| `rules` | Rule ID to a severity, or `off` | none |
| `custom_rules` | [Your own patterns](custom-rules.md) | none |
| `report.formats` | `terminal`, `html`, `json`, `markdown`, `sarif` | `terminal` |
| `report.output_directory` | Where files go. Not a source folder. | `build/flutter_guard` |
| `code_quality.max_file_lines` | Limit for FPG-QLT-003 | 800 |
| `code_quality.min_coverage` | Target for FPG-TST-002, read from `coverage/lcov.info` | off |

Globs use forward slashes on every system. `**` crosses folders.

## Accept a finding

```yaml
ignore:
  - rule: FPG-SEC-010
    path: lib/dev/**        # optional
    reason: Local device API without TLS support
    expires: 2027-06-30     # optional, last valid day
```

After the date the finding counts again, and FPG-CFG-002 points at the entry.

For one line, put a comment on it or on the line above. The reason after `--` is required:

```dart
// flutter_guard:ignore FPG-SEC-010 -- Local device API without TLS support
```

Suppressed findings stay in every report, marked as suppressed.

## Baseline

`flutter_guard baseline` records today's findings in `flutter_guard_baseline.json`. Commit it. From then on only new findings fail. The file holds rule IDs, paths and hashes, never a secret.

A finding keeps its identity when lines move. For keys with a known provider format, replacing the key counts as a new finding. For other literals it does not, because a hash of a weak password could be guessed.

## Command line over configuration

`--fail-on`, `--min-score`, `--platform` and the area flags win over the file. `--ignore-config` skips the configuration and baseline completely. Use it when you audit code you do not trust, because a project can otherwise accept its own findings.
