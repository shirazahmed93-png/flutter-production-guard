import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';
import 'package:flutter_production_guard/src/configuration/template.dart';
import 'package:test/test.dart';

void main() {
  test('reads every documented key', () {
    final c = GuardConfig.parse('''
version: 1
audit:
  security: true
  code_quality: false
platforms: [android, web]
severity_threshold: medium
min_score: 80
exclude:
  - packages/legacy/**
ignore:
  - rule: FPG-SEC-010
    path: lib/dev/**
    reason: Local device API
    expires: 2027-03-31
rules:
  FPG-QLT-003: off
  FPG-QLT-004: medium
custom_rules:
  - id: ACME-001
    title: No legacy client
    pattern: 'LegacyClient\\('
    severity: high
report:
  formats: [terminal, sarif]
  output_directory: reports
code_quality:
  max_file_lines: 500
  min_coverage: 70
''');
    expect(c.enabled(AuditModule.security), isTrue);
    expect(c.enabled(AuditModule.codeQuality), isFalse);
    expect(c.enabled(AuditModule.dependencies), isTrue);
    expect(c.platforms, {AuditPlatform.android, AuditPlatform.web});
    expect(c.failOn, Severity.medium);
    expect(c.minScore, 80);
    expect(c.exclude, contains('packages/legacy/**'));
    expect(c.exclude, contains('build/**'));
    expect(c.ignore.single.expires, DateTime.utc(2027, 3, 31));
    expect(c.ruleOverrides, {
      'FPG-QLT-003': null,
      'FPG-QLT-004': Severity.medium,
    });
    expect(c.customRules.single.files, 'lib/**.dart');
    expect(c.formats, ['terminal', 'sarif']);
    expect(c.maxFileLines, 500);
    expect(c.minCoverage, 70);
  });

  test('the example from the project brief is valid', () {
    GuardConfig.parse('''
version: 1
audit:
  security: true
  dependencies: true
  code_quality: true
  release_readiness: true
platforms:
  - android
  - ios
  - web
  - windows
severity_threshold: high
exclude:
  - build/**
  - .dart_tool/**
report:
  formats:
    - terminal
    - json
    - html
    - sarif
''');
  });

  test('init writes a valid file, also when everything is uncommented', () {
    for (final platforms in [
      <String>[],
      ['android', 'ios'],
    ]) {
      final text = configTemplate(platforms);
      expect(GuardConfig.parse(text).found, isTrue);
      final all = text
          .split('\n')
          .map(
            (l) => l.replaceFirstMapped(
              RegExp(r'^(\s*)# (?=\s*[-\w]+:|\s*- )'),
              (m) => m[1]!,
            ),
          )
          .where((l) => !l.startsWith('Every key') && !l.contains('Lowest sev'))
          .where((l) => !RegExp(r'^[A-Z]').hasMatch(l))
          .join('\n');
      expect(GuardConfig.parse(all).ignore, hasLength(1));
    }
  });

  test('empty configuration and defaults', () {
    expect(GuardConfig.parse('').found, isTrue);
    expect(GuardConfig.parse('version: 1').failOn, Severity.high);
    expect(
      GuardConfig.parse('version: 1\nseverity_threshold: none').failOn,
      isNull,
    );
  });

  test('mistakes are explained with a line number', () {
    for (final (text, message, line) in [
      ('a: [', 'Not valid YAML', null),
      ('- a', 'must be a mapping', 1),
      ('audit: {}', 'Missing "version: 1"', 1),
      ('version: 2', 'Unsupported version', 1),
      ('version: 1\nplatform: [ios]', 'Unknown key "platform"', 2),
      ('version: 1\nplatforms: [amiga]', 'Unknown platform "amiga"', 2),
      ('version: 1\nplatforms: ios', 'must be a list', 2),
      ('version: 1\nseverity_threshold: bad', 'Unknown severity "bad"', 2),
      ('version: 1\nmin_score: 101', 'from 0 to 100', 2),
      ('version: 1\naudit:\n  security: maybe', 'must be true or false', 3),
      ('version: 1\nreport:\n  formats: [pdf]', 'Unknown report format', 3),
      (
        'version: 1\nreport:\n  output_directory: ../x',
        'inside the project',
        3,
      ),
      (
        'version: 1\nreport:\n  output_directory: C:\\x',
        'inside the project',
        3,
      ),
      ('version: 1\nignore:\n  - reason: because', 'needs a "rule"', 3),
      ('version: 1\nignore:\n  - rule: FPG-SEC-001', 'needs a "reason"', 3),
      (
        'version: 1\nignore:\n  - rule: X-1\n    reason: because\n    expires: soon',
        'must be a date',
        3,
      ),
      ('version: 1\nrules:\n  FPG-SEC-001: loud', 'Unknown severity', 3),
      (
        'version: 1\ncustom_rules:\n  - id: FPG-X-1\n    title: t\n    pattern: x',
        'must not start with FPG-',
        3,
      ),
      (
        'version: 1\ncustom_rules:\n  - id: ACME-1\n    title: t\n    pattern: "("',
        'Invalid pattern',
        3,
      ),
    ]) {
      expect(
        () => GuardConfig.parse(text),
        throwsA(
          isA<ConfigException>()
              .having((e) => e.message, 'message', contains(message))
              .having((e) => line == null || e.line == line, 'line', isTrue),
        ),
        reason: text,
      );
    }
  });

  test('the example configuration in the repository is valid', () {
    GuardConfig.parse(File('example/flutter_guard.yaml').readAsStringSync());
  });
}
