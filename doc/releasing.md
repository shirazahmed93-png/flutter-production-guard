# Releasing

## Every release

1. Check each entry in `lib/src/core/policy.dart` against its source and update `verifiedOn`.
2. Set the version in `pubspec.yaml`, `lib/src/version.dart`, the README and the example workflows. Tests check the first two.
3. Write the changelog entry.
4. Run the commands in [CONTRIBUTING.md](../CONTRIBUTING.md#set-up), then `dart pub publish --dry-run`. It must report 0 warnings.
5. Merge, and wait until CI is green on all three systems.
6. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
7. Approve the `pub.dev` environment in the Actions run.
8. Create the GitHub release from the tag, with the changelog entry as its text.
9. Install the published version on a clean machine and audit a real app.

## The first release

pub.dev accepts automated publishing only for packages that already exist, so version 0.1.0 is published by hand with `dart pub publish`. Afterwards:

1. On pub.dev, open the package's **Admin** tab, enable publishing from GitHub Actions for `shirazahmed93-png/flutter-production-guard` with the tag pattern `v{{version}}`, and require the environment `pub.dev`.
2. On GitHub, create the environment `pub.dev` with yourself as required reviewer.
3. Protect tags that match `v*`, and protect `main`.
4. Turn on private vulnerability reporting, Dependabot alerts and secret scanning.

A published version cannot be deleted, only retracted within 7 days.

## The website

`dart run tool/build_site.dart` writes plain files to `website/`. There is nothing to build on the server. Upload the contents of that folder to any web host, for example with the cPanel file manager. All links are relative, so a subfolder works.
