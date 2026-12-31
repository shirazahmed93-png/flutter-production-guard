# Contributing

Thank you for helping. Reports of false positives from real projects are the most valuable contribution.

## Report a false positive or a missed problem

Open an issue with the rule ID and the smallest file that shows it. Remove names, keys and anything private.

## Set up

You need Dart 3.8 or later and git.

```sh
git clone https://github.com/shirazahmed93-png/flutter-production-guard
cd flutter-production-guard
dart pub get
dart test test integration_test
dart run bin/flutter_guard.dart audit --path path/to/an/app
```

Before you open a pull request:

```sh
dart format bin lib test integration_test example tool
dart analyze --fatal-infos bin lib test integration_test example tool
dart test test integration_test
dart run tool/build_site.dart   # regenerates doc/rules.md and the website
```

Set `FLUTTER_ROOT` to include the template icon test, and `FPG_ONLINE_TESTS=1` to include the one test that contacts pub.dev.

## Add a rule

1. Check that `dart analyze` or a standard lint does not already cover it.
2. Find a primary source: official documentation, a store policy or a specification. A blog post is not enough.
3. Add the rule to the matching file in `lib/src`. The next free number in its group is its ID. IDs are never reused.
4. Values that change over time, such as API levels, go into `lib/src/core/policy.dart` with a date and a source.
5. Say how it can be wrong in `falsePositives`, and choose the confidence honestly.
6. Add a case to `test/rules_test.dart` that must report and one that must stay silent. A test fails if a rule has neither.
7. Run it on three or more open-source apps and look at every finding. Describe the result in the pull request.

If a rule cannot reach a verdict, it must call `report.skip` or `report.manual`. Never let it pass by default.

## Security of the tool itself

Treat every byte of an audited project as hostile. Do not run anything from it, do not follow links out of it, never put a raw value in a message, and keep regular expressions linear: bound every repeat, as `[^>]{0,300}` does. `test/regression_test.dart` shows what has gone wrong before.

Never commit something that looks like a real credential, even a fake one. Build it at run time as `test/support.dart` does.

## Good first tasks

These are real gaps, small enough for a first change:

- **Detect a hardcoded `google_mobile_ads` test ad unit in release code.** The IDs are published by Google.
- **FPG-IOS-002:** add the `NSLocalNetworkUsageDescription` and `NSAppleMusicUsageDescription` keys to `usageApis`.
- **FPG-DEP-009:** recognise the EUPL, Zlib and BSL-1.0 licences in `detectLicense`.
- **`rules list`:** add `--module` and `--severity` filters.
- **Docs:** add GitLab CI, Codemagic and Bitbucket examples to `doc/ci.md`, tested on a real pipeline.

Comment on the issue before you start, so that two people do not do the same work.

## Licence

Contributions are accepted under the [MIT licence](LICENSE). By sending one you confirm that you may do so.
