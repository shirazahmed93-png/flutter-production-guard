# Reports

```sh
flutter_guard report --format html              # build/flutter_guard/report.html
flutter_guard report --format sarif -o out.sarif
flutter_guard audit --format json > audit.json
```

`report` always exits with 0 if it could write the file. `audit` follows the threshold.

| Format | For |
| --- | --- |
| `html` | People. One file, works offline, light and dark, prints well. |
| `markdown` | Job summaries and pull request comments. |
| `sarif` | GitHub code scanning and other security tools. SARIF 2.1.0. |
| `json` | Your own scripts. |

Every report leaves secrets out. Reports still describe weaknesses in your app, so treat them as confidential.

## JSON

`schemaVersion` changes only when a field is removed or changes meaning. New fields can appear at any time.

| Field | Content |
| --- | --- |
| `score.overall` | 0 to 100, or null |
| `score.categories[]` | `id`, `score` (or null), `weight`, `checks`, `findings` |
| `counts` | Active findings per severity |
| `findings[]` | `ruleId`, `severity`, `confidence`, `message`, `fix`, `path`, `line`, `fingerprint`, `suppressed` |
| `checks[]` | Every rule with a `status`: `passed`, `failed`, `skipped`, `manual`, `notApplicable` or `error`, and a `note` |
| `manualChecks[]` | What a person has to confirm |
| `notes[]` | Limits of this run |
| `licenses` | Package to detected licence |
| `offline`, `partial` | Whether checks were left out on purpose |

## SARIF in a monorepo

Paths are relative to the audited project. If it is not at the repository root, add `--sarif-prefix apps/mobile`.
