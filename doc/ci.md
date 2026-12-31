# Continuous integration

Run `flutter pub get` first. Without it the plugin checks are skipped.

## GitHub Actions

The shortest version is in the [README](../README.md#github-actions). Complete workflows are in [`example/workflows`](../example/workflows).

| Input | Meaning | Default |
| --- | --- | --- |
| `path` | Project directory | `.` |
| `version` | Package version | latest |
| `fail-on` | Lowest failing severity | from the configuration |
| `strict` | Also fail on medium findings and skipped checks | `false` |
| `offline` | Do not contact pub.dev | `false` |
| `ignore-config` | Ignore the project's configuration and baseline | `false` |
| `sarif-prefix` | Project path inside the repository | |

Outputs: `sarif` and `html`, the paths of the reports. The Markdown summary is added to the job page.

Uploading SARIF is free for public repositories. Private ones need GitHub Code Security.

**Pull requests from forks:** a pull request can change `flutter_guard.yaml` and accept its own findings. Review that file like code, or set `ignore-config: 'true'`. Do not use `pull_request_target` for this.

## Any other system

```sh
flutter pub get
dart pub global activate flutter_production_guard
dart pub global run flutter_production_guard:flutter_guard audit --ci
```

## Exit codes

| Code | Meaning |
| ---: | --- |
| 0 | Nothing reached the threshold |
| 1 | A finding did, or the score is below the minimum |
| 2 | A check failed to run, or with `--strict`, was skipped |
| 64 | Wrong command line |
| 65 | Invalid configuration or baseline |
| 66 | No project found |
| 70 | Internal error. Please report it. |
| 73 | A report could not be written |

## Start on an existing app

1. `flutter_guard audit`, and fix what is critical.
2. `flutter_guard baseline`, and commit the file.
3. Add the workflow. Only new findings fail now.
4. Work through the baseline and run step 2 again as it shrinks.
