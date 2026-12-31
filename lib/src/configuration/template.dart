/// Files written by `flutter_guard init`.
library;

/// A commented configuration for an app with [platforms].
String configTemplate(List<String> platforms) =>
    '''
# Flutter Production Guard
# Every key: https://github.com/shirazahmed93-png/flutter-production-guard/blob/main/doc/configuration.md
version: 1

audit:
  security: true
  firebase: true
  dependencies: true
  platform: true
  code_quality: true
  release_readiness: true
${platforms.isEmpty ? '' : '\nplatforms:\n${platforms.map((p) => '  - $p').join('\n')}\n'}
# Lowest severity that fails the audit: critical, high, medium, low, info, none
severity_threshold: high

# build/ and .dart_tool/ are always excluded.
# exclude:
#   - packages/legacy/**

report:
  formats:
    - terminal
    # - html
    # - json
    # - markdown
    # - sarif

# Accept a finding. The reason is required; the date is optional.
# ignore:
#   - rule: FPG-SEC-010
#     path: lib/dev/**
#     reason: Local device API without TLS support
#     expires: 2027-06-30

# Change a severity, or switch a rule off.
# rules:
#   FPG-QLT-003: off
''';

/// A GitHub Actions workflow.
const workflowTemplate = r'''
name: Flutter Production Guard

on:
  pull_request:
  push:
    branches: [main]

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
      - run: dart pub global activate flutter_production_guard
      - run: dart pub global run flutter_production_guard:flutter_guard audit --ci
''';
