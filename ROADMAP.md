# Roadmap

What is likely to come, in order. No dates: this is maintained in spare time. Open an issue to argue for a different order.

## Next

- Audit every package of a pub workspace or monorepo in one run
- Read the merged manifest of a finished build, if there is one, to see permissions from native libraries
- Flavours: check each applicationId and Firebase configuration on its own
- Windows and macOS terminals tested by hand, not only in CI

## Later

- `flutter_guard diff` between two JSON reports
- Unused assets and oversized images
- 16 KB page size check for native libraries in a built bundle
- Optional, reviewed fixes: always a dry run first, never during an audit

## Not planned

- A cloud service, accounts or telemetry
- Reading live Firebase or store settings, because that needs credentials
- Rules the Dart analyzer already has
