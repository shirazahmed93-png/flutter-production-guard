# Security model

The audited project is untrusted. You should be able to run the audit on a repository you have just cloned.

| Threat | Protection |
| --- | --- |
| The project runs code | Nothing from it is executed. `--run-tools` is the exception, because analyzer plugins are project code. |
| A planted `git.exe` or `dart.bat` | Programs are looked up on absolute `PATH` entries outside the project only. |
| Git configuration that starts programs | `core.fsmonitor` and hooks are overridden. |
| Links that lead out of the project | Not followed when reading. Refused when writing, also in parent folders. |
| Secrets in output | Rules describe values by length. A second pass redacts known formats in every string. |
| HTML, Markdown or terminal injection | Everything is escaped, control characters are removed, and the HTML report has a policy that blocks all network access and foreign scripts. |
| Input that hangs the tool | Files over 1 MB are not scanned and are named in the report. Repeats in patterns are bounded, and tests time hostile files. Patterns from the configuration run in an isolate with a time limit. |
| A project that accepts its own findings | Suppressions, exclusions and disabled rules appear in every report. `--ignore-config` ignores them. |

## What leaves your machine

The names of packages that your lockfile already takes from pub.dev, sent to pub.dev. Nothing else, and nothing at all with `--offline`.

`dart pub` itself has its own settings: see `dart --disable-analytics`.

## Limits

- Static checks miss things. Secrets that are split, encoded or loaded at run time are not found.
- Only the current files are read, not the git history. Use a history scanner such as [gitleaks](https://github.com/gitleaks/gitleaks) for that.
- Local Firebase rules say nothing about the deployed ones.
- Permissions from native Android libraries appear only after a build.
