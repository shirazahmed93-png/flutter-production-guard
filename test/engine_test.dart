import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter_production_guard/flutter_production_guard.dart';
import 'package:flutter_production_guard/src/core/baseline.dart';
import 'package:flutter_production_guard/src/core/policy.dart';
import 'package:flutter_production_guard/src/core/process.dart';
import 'package:flutter_production_guard/src/core/redact.dart';
import 'package:flutter_production_guard/src/rules/custom.dart';
import 'package:flutter_production_guard/src/version.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support.dart';

RuleInfo _info(
  AuditCategory category, {
  String id = 'T-1',
  Severity severity = Severity.high,
}) => RuleInfo(
  id: id,
  title: 't',
  module: AuditModule.security,
  category: category,
  severity: severity,
  why: 'w',
  fix: 'f',
);

CheckResult _result(
  AuditCategory category, [
  List<(Severity, Confidence)> findings = const [],
]) {
  final info = _info(category);
  return CheckResult(
    rule: info,
    status: findings.isEmpty ? CheckStatus.passed : CheckStatus.failed,
    findings: [
      for (final (s, c) in findings)
        Finding(
          rule: info,
          severity: s,
          confidence: c,
          message: 'm',
          fix: 'f',
          fingerprint: 'x',
        ),
    ],
  );
}

Future<AuditResult> _audit(
  Map<String, String> files,
  List<Rule> rules, {
  GuardConfig config = const GuardConfig(),
  RuleSelection selection = const RuleSelection(),
}) async => AuditEngine(rules).run(
  AuditContext(
    project: await Project.load(writeFiles(files).path),
    config: config,
    now: testNow,
  ),
  selection: selection,
);

void main() {
  group('scoring', () {
    test('is 100 when everything passes and null when nothing ran', () {
      expect(Scorecard.of([_result(AuditCategory.security)]).overall, 100);
      final empty = Scorecard.of(const []);
      expect(empty.overall, isNull);
      expect(empty.categories.every((c) => c.score == null), isTrue);
    });

    test('skipped checks never earn points', () {
      final score = Scorecard.of([
        CheckResult(
          rule: _info(AuditCategory.testing),
          status: CheckStatus.skipped,
        ),
        _result(AuditCategory.security),
      ]);
      final testing = score.categories.firstWhere(
        (c) => c.category == AuditCategory.testing,
      );
      expect(testing.score, isNull);
      expect(testing.checks, 0);
    });

    test('caps the total while something serious is open', () {
      final others = [
        for (final c in AuditCategory.values)
          if (c != AuditCategory.codeQuality) _result(c),
      ];
      Scorecard with_(Severity s, Confidence c) => Scorecard.of([
        ...others,
        _result(AuditCategory.codeQuality, [(s, c)]),
      ]);
      expect(with_(Severity.critical, Confidence.high).overall, 39);
      expect(with_(Severity.high, Confidence.high).overall, 69);
      expect(with_(Severity.high, Confidence.high).cap, Severity.high);
      // A low-confidence hint must not cap the score.
      expect(with_(Severity.high, Confidence.low).overall, greaterThan(90));
      expect(with_(Severity.medium, Confidence.high).cap, isNull);
    });

    test('repeats of one problem have a limit', () {
      int security(int n) => Scorecard.of([
        _result(
          AuditCategory.security,
          List.filled(n, (Severity.medium, Confidence.high)),
        ),
      ]).categories.first.score!;
      expect(security(1), 90);
      expect(security(2), 80);
      expect(security(50), 80);
    });
  });

  group('redaction', () {
    test('removes every known secret format', () {
      for (final secret in [
        Fake.aws,
        Fake.github,
        Fake.stripe,
        Fake.slack,
        Fake.google,
        Fake.jwt,
        Fake.pem,
      ]) {
        final cleaned = Redactor.clean('before $secret after');
        expect(cleaned, isNot(contains(secret.trim())));
        expect(cleaned, startsWith('before [redacted'));
      }
      expect(
        Redactor.clean('https://bob:hunter2@git.shop.in/x'),
        isNot(contains('hunter2')),
      );
    });

    test('strips terminal escapes and bidirectional overrides', () {
      expect(Redactor.clean('a\x1B[31mb\u202Ec\x07\r'), 'a[31mbc');
      expect(Redactor.clean('keep\nlines\tand ünïcode'), contains('ünïcode'));
    });

    test('every pattern compiles and stays fast on hostile input', () {
      final watch = Stopwatch()..start();
      for (final unit in [
        'A',
        'eyJ',
        'sk_live_',
        '-----BEGIN ',
        '://a:',
        '1:AA',
      ]) {
        Redactor.clean(unit * 20000);
      }
      expect(watch.elapsed, lessThan(const Duration(seconds: 10)));
    });
  });

  group('suppression', () {
    final files = {
      ...androidApp,
      'lib/main.dart':
          '// flutter_guard:ignore FPG-SEC-010 -- Old printer, see issue 12\n'
          "final a = 'http://printer.shop.in';\n"
          "final b = 'http://other.shop.in';\n",
    };

    test('inline comments cover one line and need a reason', () async {
      final r = await check('FPG-SEC-010', files);
      expect(r.findings, hasLength(2));
      expect(r.findings.first.suppression!.reason, 'Old printer, see issue 12');
      expect(r.findings.last.active, isTrue);
      final bare = await check('FPG-SEC-010', {
        ...files,
        'lib/main.dart':
            "final a = 'http://printer.shop.in'; // flutter_guard:ignore FPG-SEC-010\n",
      });
      expect(bare.findings.single.active, isTrue);
    });

    test('configuration entries respect path and expiry', () async {
      String config(String path, String date) =>
          'version: 1\nignore:\n  - rule: FPG-SEC-010\n    path: $path\n'
          '    reason: Known device\n    expires: $date\n';
      Future<int> open(String c) async => (await check(
        'FPG-SEC-010',
        files,
        config: c,
      )).findings.where((f) => f.active).length;
      expect(await open(config('lib/**', '2027-01-31')), 0);
      expect(await open(config('test/**', '2027-01-31')), 1);
      expect(await open(config('lib/**', '2026-12-30')), 1);
    });

    test('a baseline hides old findings, not new ones', () async {
      final before = await check('FPG-SEC-010', files);
      final text = Baseline.encode(before.findings, testNow);
      final after = await check('FPG-SEC-010', {
        ...files,
        // Moving a line must not bring the finding back.
        'lib/main.dart':
            "\n\n\n${files['lib/main.dart']}final c = 'http://new.shop.in';\n",
      }, baseline: Baseline.parse(text));
      final active = after.findings.where((f) => f.active);
      expect(active.single.message, contains('new.shop.in'));
    });

    test('fingerprints are independent of the secret value', () async {
      Future<String> print_(String secret) async => (await check(
        'FPG-SEC-003',
        {...androidApp, 'lib/main.dart': "final apiSecret = '$secret';"},
      )).findings.single.fingerprint;
      expect(
        await print_(Fake.generic),
        await print_(Fake.generic.split('').reversed.join()),
      );
    });
  });

  group('engine', () {
    test('a crashing rule is an error, never a pass', () async {
      final secret = Fake.github;
      final r = await _audit(androidApp, [
        Rule(_info(AuditCategory.security), (_, _) => throw StateError(secret)),
      ]);
      expect(r.checks.single.status, CheckStatus.error);
      expect(r.checks.single.note, isNot(contains(secret)));
      expect(r.score.overall, isNull);
    });

    test('malformed files are reported as unreadable', () async {
      final r = await check('FPG-AND-013', {
        ...androidApp,
        'android/app/src/main/AndroidManifest.xml': '<manifest><broken',
      });
      expect(r.status, CheckStatus.error);
      expect(r.note, contains('Could not parse'));
    });

    test('modules and rules can be switched off', () async {
      final off = GuardConfig.parse(
        'version: 1\naudit:\n  security: false\nrules:\n  FPG-QLT-004: off\n  FPG-DEP-003: low\n',
      );
      final r = await _audit(
        {
          ...androidApp,
          'pubspec.yaml':
              '$minimalPubspec\ndependency_overrides:\n  a: ^1.0.0\n',
          'lib/main.dart': 'void main() { print(1); }',
        },
        builtInRules,
        config: off,
      );
      CheckResult of(String id) => r.checks.firstWhere((c) => c.rule.id == id);
      expect(of('FPG-SEC-001').status, CheckStatus.skipped);
      expect(of('FPG-QLT-004').status, CheckStatus.skipped);
      expect(of('FPG-DEP-003').findings.single.severity, Severity.low);
      expect(r.partial, isTrue);
    });

    test('platform selection limits platform rules', () async {
      final files = {...androidApp, 'ios/Runner/Info.plist': plist('')};
      final r = await _audit(
        files,
        builtInRules,
        selection: const RuleSelection(platforms: {AuditPlatform.ios}),
      );
      CheckStatus of(String id) =>
          r.checks.firstWhere((c) => c.rule.id == id).status;
      expect(of('FPG-AND-013'), CheckStatus.notApplicable);
      expect(of('FPG-IOS-009'), CheckStatus.failed);
    });

    test('says when the store policy data is old', () async {
      expect(Policy.isStale(testNow), isFalse);
      expect(Policy.isStale(DateTime.utc(2028)), isTrue);
    });

    test('packages and plugins skip app checks', () async {
      final r = await _audit({
        'pubspec.yaml':
            'name: x\ndependencies:\n  flutter:\n    sdk: flutter\n',
        'lib/x.dart': '',
      }, builtInRules);
      expect(r.kind, ProjectKind.package);
      expect(r.manualChecks, isEmpty);
      expect(
        r.checks.where((c) => c.rule.id.startsWith('FPG-AND')),
        everyElement(
          isA<CheckResult>().having(
            (c) => c.status,
            'status',
            CheckStatus.notApplicable,
          ),
        ),
      );
    });

    test('custom patterns find text and give up on hostile ones', () async {
      CustomRule custom(String pattern) => CustomRule(
        id: 'ACME-001',
        title: 'No legacy client',
        pattern: pattern,
        files: 'lib/**.dart',
        severity: Severity.high,
        message: 'Use the new client',
        fix: 'x',
      );
      final files = {
        ...androidApp,
        'lib/main.dart': '\nLegacyClient();\n// ${'a' * 60}!\n',
      };
      final hit = await _audit(files, [customRule(custom('LegacyClient'))]);
      expect(hit.active.single.line, 2);
      final bomb = await _audit(files, [
        customRule(custom(r'(a+)+$'), timeout: const Duration(seconds: 1)),
      ]);
      expect(bomb.checks.single.status, CheckStatus.skipped);
    });
  });

  group('project', () {
    test('explains where projects are when there is none here', () async {
      final dir = writeFiles({'apps/one/pubspec.yaml': 'name: one'});
      await expectLater(
        Project.load(dir.path),
        throwsA(
          isA<ProjectException>().having(
            (e) => e.message,
            'message',
            contains(p.join('apps', 'one')),
          ),
        ),
      );
      await expectLater(
        Project.load('${dir.path}/none'),
        throwsA(isA<ProjectException>()),
      );
    });

    test('rejects a broken pubspec with a line number', () async {
      for (final bad in ['name: [', '- a\n', 'a: b: c']) {
        await expectLater(
          Project.load(writeFiles({'pubspec.yaml': bad}).path),
          throwsA(isA<ProjectException>()),
        );
      }
    });

    test('does not follow links out of the project', () async {
      final outside = writeFiles({'secret.dart': 'x'});
      final dir = writeFiles(androidApp);
      Link('${dir.path}/lib/out').createSync(outside.path);
      final project = await Project.load(dir.path);
      expect(project.files.where((f) => f.contains('secret')), isEmpty);
    }, testOn: '!windows');

    test('handles Windows line endings, BOMs and binary files', () async {
      final r = await check('FPG-SEC-010', {
        ...androidApp,
        'lib/main.dart':
            "\uFEFFvoid main() {}\r\nfinal a = 'http://a.shop.in';\r\n",
        'lib/bin.dart': "\u0000'http://b.shop.in'",
      });
      expect(r.findings.single.line, 2);
    });

    test('lists text files that are too large to scan', () async {
      final result = await _audit({
        ...androidApp,
        'assets/big.json': ' ' * (Project.maxFileBytes + 1),
      }, builtInRules);
      expect(result.notes.join(), contains('assets/big.json'));
    });

    test('never starts a program planted in the project', () {
      final dir = writeFiles({'git': '', 'git.exe': ''});
      final found = findExecutable('git', untrusted: dir.path);
      expect(found == null || !p.isWithin(dir.path, found), isTrue);
    });

    test('git configuration in the project cannot run commands', () async {
      final dir = writeFiles(androidApp);
      commit(dir);
      final marker = p.join(dir.path, 'pwned');
      final hook = File(p.join(dir.path, 'hook.sh'))
        ..writeAsStringSync('#!/bin/sh\ntouch "$marker"\n');
      Process.runSync('chmod', ['+x', hook.path]);
      Process.runSync('git', [
        'config',
        'core.fsmonitor',
        hook.path,
      ], workingDirectory: dir.path);
      final project = await Project.load(dir.path);
      expect(project.git.available, isTrue);
      expect(File(marker).existsSync(), isFalse);
    }, testOn: '!windows');
  });

  test('random garbage never crashes the audit', () async {
    final random = Random(7);
    const pieces = [
      '{',
      '}',
      '"',
      "'",
      '\n',
      '/*',
      '//',
      r'${',
      '<',
      '>',
      '</',
      'match /',
      'allow read: if',
      'android {',
      'release',
      '=',
      '(',
      ')',
      '\u0000',
      '🙂',
      'print(',
      '[',
      ']',
      ':',
      '- ',
      '&',
      r'\',
      '<key>',
      '<dict>',
      "'''",
    ];
    String noise() => [
      for (var i = 0; i < 200; i++) pieces[random.nextInt(pieces.length)],
    ].join();
    for (var round = 0; round < 25; round++) {
      final result = await _audit({
        ...androidApp,
        for (final f in [
          'lib/main.dart',
          'pubspec.lock',
          'firestore.rules',
          'firebase.json',
          'android/app/build.gradle.kts',
          'android/app/src/main/AndroidManifest.xml',
          'android/app/google-services.json',
          'ios/Runner/Info.plist',
          'ios/Runner.xcodeproj/project.pbxproj',
          'web/index.html',
          'coverage/lcov.info',
          '.dart_tool/package_config.json',
          '.flutter-plugins-dependencies',
        ])
          f: noise(),
      }, builtInRules);
      for (final c in result.checks.where(
        (c) => c.status == CheckStatus.error,
      )) {
        // Unreadable input is fine; a crash in our own code is not.
        expect(c.note, startsWith('Could not parse'), reason: c.rule.id);
      }
      htmlReport(result);
      sarifReport(result);
      jsonDecode(jsonReport(result));
      markdownReport(result);
    }
  });

  test('a project with 3000 files is audited quickly', () async {
    final body = List.filled(
      60,
      "void f(String a) { debugPrint('x \$a'); /* c */ }",
    ).join('\n');
    final files = {
      ...androidApp,
      for (var i = 0; i < 3000; i++) 'lib/f$i.dart': body,
    };
    final watch = Stopwatch()..start();
    final result = await _audit(files, builtInRules);
    expect(result.filesScanned, greaterThan(3000));
    // Generous: this guards against quadratic behaviour, not slow machines.
    expect(watch.elapsed, lessThan(const Duration(seconds: 60)));
  }, timeout: const Timeout(Duration(minutes: 3)));

  test('the version constant matches pubspec.yaml', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(pubspec, contains('\nversion: $packageVersion\n'));
    expect(
      File('CHANGELOG.md').readAsStringSync(),
      contains('## $packageVersion'),
    );
  });
}
