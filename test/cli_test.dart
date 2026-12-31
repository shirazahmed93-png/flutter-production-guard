import 'dart:convert';
import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';
import 'package:flutter_production_guard/src/reporting/markdown_report.dart';
import 'package:flutter_production_guard/src/reporting/terminal_report.dart';
import 'package:test/test.dart';

import 'fixtures.dart';
import 'support.dart';

void main() {
  late Directory bad;
  late Directory clean;

  setUp(() {
    bad = fixture('vulnerable_app');
    clean = fixture('clean_app');
    commit(bad);
    commit(clean);
  });

  Future<({int code, String out, String err})> audit(
    Directory dir, [
    List<String> more = const [],
  ]) => cli(['audit', '-p', dir.path, '--ci', '--offline', ...more]);

  group('audit', () {
    test('finds the planted problems', () async {
      final r = await audit(bad, ['--format', 'json']);
      expect(r.code, ExitCodes.findings);
      final json = jsonDecode(r.out) as Map<String, Object?>;
      final ids = {
        for (final f in json['findings'] as List)
          (f as Map)['ruleId'] as String,
      };
      expect(
        ids,
        containsAll([
          'FPG-SEC-001', 'FPG-SEC-003', 'FPG-SEC-005', 'FPG-SEC-006', //
          'FPG-SEC-007', 'FPG-SEC-010', 'FPG-SEC-011', 'FPG-SEC-013',
          'FPG-SEC-015', 'FPG-CFG-001', 'FPG-FIR-001', 'FPG-FIR-007',
          'FPG-FIR-008', 'FPG-FIR-009', 'FPG-DEP-002', 'FPG-DEP-003',
          'FPG-DEP-005', 'FPG-DEP-006', 'FPG-DEP-008', 'FPG-AND-001',
          'FPG-AND-002', 'FPG-AND-004', 'FPG-AND-005', 'FPG-AND-006',
          'FPG-AND-007', 'FPG-AND-010', 'FPG-AND-011', 'FPG-AND-012',
          'FPG-AND-014', 'FPG-AND-016', 'FPG-IOS-001', 'FPG-IOS-003',
          'FPG-IOS-008', 'FPG-WEB-001', 'FPG-WEB-002', 'FPG-LIN-001',
          'FPG-QLT-001', 'FPG-QLT-004', 'FPG-QLT-005', 'FPG-TST-001',
          'FPG-REL-001', 'FPG-REL-003', 'FPG-REL-004',
        ]),
      );
    });

    test('has nothing to say about the clean project', () async {
      final r = await audit(clean, ['--strict', '--format', 'json']);
      final json = jsonDecode(r.out) as Map<String, Object?>;
      expect(json['findings'], isEmpty);
      expect((json['score'] as Map)['overall'], 100);
      // Unverified items are listed even with a perfect score.
      expect(json['manualChecks'], isNotEmpty);
    });

    test('never changes the project', () async {
      String state() =>
          Process.runSync('git', [
                'status',
                '--porcelain',
                '--ignored',
              ], workingDirectory: bad.path).stdout
              as String;
      final before = state();
      await audit(bad, ['-v']);
      await cli(['rules', 'list', '-p', bad.path]);
      await cli(['doctor', '-p', bad.path, '--offline']);
      expect(state(), before);
    });

    test('no secret reaches any output', () async {
      final outputs = <String>[];
      for (final format in ['terminal', 'json', 'html', 'markdown', 'sarif']) {
        final r = await audit(bad, ['--format', format, '-v']);
        outputs.add(r.out + r.err);
      }
      await cli(['baseline', '-p', bad.path, '--offline']);
      outputs.add(
        File('${bad.path}/flutter_guard_baseline.json').readAsStringSync(),
      );
      for (final text in outputs) {
        expect(text.length, greaterThan(500));
        for (final secret in [...Fake.all, 'correct-horse']) {
          expect(text, isNot(contains(secret)));
        }
      }
    });
  });

  group('exit codes', () {
    test('follow the threshold', () async {
      expect((await audit(bad)).code, 1);
      expect((await audit(bad, ['--fail-on', 'none'])).code, 0);
      expect((await audit(clean)).code, 0);
      final lowOnly = ['--rule', 'FPG-QLT-004'];
      expect((await audit(bad, lowOnly)).code, 0);
      expect((await audit(bad, [...lowOnly, '--fail-on', 'low'])).code, 1);
    });

    test('min-score', () async {
      final r = await audit(bad, ['--fail-on', 'none', '--min-score', '90']);
      expect(r.code, 1);
      expect(r.err, contains('below the minimum'));
      expect((await audit(bad, ['--min-score', 'x'])).code, 64);
    });

    test(
      'strict fails on medium findings and on checks that cannot run',
      () async {
        final medium = ['--rule', 'FPG-TST-001'];
        expect((await audit(bad, medium)).code, 0);
        expect((await audit(bad, [...medium, '--strict'])).code, 1);
        File('${clean.path}/firebase.json').writeAsStringSync('{');
        File('${clean.path}/.firebaserc').writeAsStringSync('{');
        final r = await audit(clean, ['--strict']);
        expect(r.code, 2);
        expect(r.err, contains('FPG-FIR-012'));
      },
    );

    test('usage, configuration and project errors differ', () async {
      expect((await cli(['audti'])).code, 64);
      expect((await cli(['audit', '--nope'])).code, 64);
      expect((await cli(['audit', bad.path])).code, 64);
      expect(
        (await cli(['audit', '--rule', 'NOPE-1', '-p', bad.path])).code,
        64,
      );
      expect((await cli(['audit', '-p', '/does/not/exist'])).code, 66);
      final config = File('${bad.path}/flutter_guard.yaml')
        ..writeAsStringSync('version: 1\nnope: 1\n');
      final r = await audit(bad);
      expect(r.code, 65);
      expect(r.err, contains('flutter_guard.yaml:2'));
      config.writeAsStringSync('version: 1\nrules:\n  FPG-XXX-001: off\n');
      expect((await audit(bad)).err, contains('Unknown rule "FPG-XXX-001"'));
      config.deleteSync();
      expect((await audit(bad, ['--config', 'none.yaml'])).code, 65);
      expect((await audit(bad, ['--baseline', 'none.json'])).code, 65);
    });
  });

  test('module flags select rules', () async {
    Future<Set<String>> prefixes(String flag) async {
      final r = await audit(bad, [flag, '--format', 'json']);
      final json = jsonDecode(r.out) as Map<String, Object?>;
      expect(json['partial'], isTrue);
      return {
        for (final c in json['checks'] as List)
          ((c as Map)['id'] as String).substring(4, 7),
      };
    }

    expect(await prefixes('--security'), {'SEC', 'CFG', 'FIR'});
    expect(await prefixes('--dependencies'), {'DEP'});
    expect(await prefixes('--quality'), {'QLT', 'TST'});
  });

  test('--offline never creates a pub.dev client', () async {
    final r = await cli([
      'audit',
      '-p',
      bad.path,
      '--offline',
      '-v',
    ], pub: () => fail('network used'));
    expect(r.out, contains('the audit is offline'));
  });

  test('baseline: old findings pass, new ones fail', () async {
    final b = await cli(['baseline', '-p', bad.path, '--offline']);
    expect(b.code, 0);
    expect(b.out, contains('critical or high'));
    expect((await audit(bad)).code, 0);
    expect((await audit(bad, ['--ignore-baseline'])).code, 1);
    File(
      '${bad.path}/lib/new.dart',
    ).writeAsStringSync("const t = '${Fake.github}';");
    expect((await audit(bad)).code, 1);
  });

  group('init', () {
    test('writes files once', () async {
      final r = await cli(['init', '--github', '-p', clean.path]);
      expect(r.code, 0);
      expect(
        File('${clean.path}/flutter_guard.yaml').readAsStringSync(),
        contains('- android'),
      );
      expect(
        File('${clean.path}/.github/workflows/flutter_guard.yml').existsSync(),
        isTrue,
      );
      expect((await audit(clean)).code, 0);
      final again = await cli(['init', '-p', clean.path]);
      expect(again.code, 64);
      expect((await cli(['init', '--force', '-p', clean.path])).code, 0);
    });
  });

  group('reports', () {
    test('are written where the configuration says', () async {
      File('${bad.path}/flutter_guard.yaml').writeAsStringSync(
        'version: 1\nreport:\n  formats: [html, json, markdown, sarif]\n',
      );
      await audit(bad);
      for (final f in ['html', 'json', 'md', 'sarif']) {
        expect(
          File('${bad.path}/build/flutter_guard/report.$f').existsSync(),
          isTrue,
        );
      }
    });

    test(
      'report writes one file or standard output and does not fail',
      () async {
        final out = '${bad.path}/out/r.html';
        final r = await cli([
          'report',
          '--format',
          'html',
          '-p',
          bad.path,
          '-o',
          out,
          '--offline', //
        ]);
        expect(r.code, 0);
        expect(File(out).readAsStringSync(), startsWith('<!DOCTYPE html>'));
        final std = await cli([
          'report', '-f', 'sarif', '-p', bad.path, '-o', '-', '--offline', //
        ]);
        expect(jsonDecode(std.out), isA<Map<String, Object?>>());
        expect((await cli(['report', '-p', bad.path])).code, 64);
      },
    );

    test('a planted link cannot redirect a report', () async {
      final target = File('${clean.path}/victim')..writeAsStringSync('keep');
      Link('${bad.path}/r.html').createSync(target.path);
      final r = await cli([
        'report', '-f', 'html', '-p', bad.path, '-o', '${bad.path}/r.html', //
        '--offline',
      ]);
      expect(r.code, ExitCodes.cannotWrite);
      expect(target.readAsStringSync(), 'keep');
    }, testOn: '!windows');

    test('HTML is inert whatever the project contains', () async {
      const evil = '<img src=x onerror=alert(1)>';
      final dir = writeFiles({
        ...androidApp,
        'pubspec.yaml':
            '${minimalPubspec.replaceFirst('demo', "'$evil'")}  "$evil": any\n',
        'lib/<b>x.dart': 'void main() { print(1); }',
        'flutter_guard.yaml':
            'version: 1\nignore:\n  - rule: FPG-QLT-004\n    reason: "</script><script>alert(2)</script>"\n',
      });
      final r = await cli([
        'audit', '-p', dir.path, '--offline', '-f', 'html', //
      ]);
      expect(r.out, isNot(contains('<img')));
      expect(r.out, isNot(contains('<script>alert')));
      expect('<script>'.allMatches(r.out), hasLength(1));
      expect(r.out, contains('&lt;img src=x'));
      expect(r.out, contains("default-src 'none'"));
      // Nothing is loaded from anywhere.
      expect(
        RegExp(
          r'<(link|img|iframe)\b|<[^>]*\ssrc=|@import|url\(',
        ).hasMatch(r.out),
        isFalse,
        reason: 'external resource',
      );
      final md = await cli([
        'audit', '-p', dir.path, '--offline', '-f', 'markdown', //
      ]);
      expect(md.out, isNot(contains('<img')));
    }, testOn: '!windows');

    test('SARIF has what GitHub code scanning needs', () async {
      final r = await audit(bad, [
        '-f', 'sarif', '--sarif-prefix', 'apps/shop', //
      ]);
      final json = jsonDecode(r.out) as Map<String, Object?>;
      expect(json['version'], '2.1.0');
      final run = (json['runs'] as List).single as Map<String, Object?>;
      final driver =
          (run['tool'] as Map<String, Object?>)['driver']
              as Map<String, Object?>;
      final rules = (driver['rules'] as List).cast<Map<String, Object?>>();
      final results = (run['results'] as List).cast<Map<String, Object?>>();
      expect(results, isNotEmpty);
      for (final rule in rules) {
        final tags = (rule['properties'] as Map)['tags'] as List;
        expect(tags.toSet(), hasLength(tags.length));
      }
      for (final result in results) {
        expect(rules[result['ruleIndex'] as int]['id'], result['ruleId']);
        final text = jsonEncode(result);
        expect(text, contains('"uri":"apps/shop/'));
        expect(text, contains('"startLine":'));
        expect(result['partialFingerprints'], isNotEmpty);
      }
    });

    test('markdown escapes tables, mentions and HTML', () {
      expect(
        escapeMarkdown('a|b @team <i> #1\n'),
        r'a\|b \@team &lt;i&gt; \#1 ',
      );
    });
  });

  test('rules list and explain', () async {
    final list = await cli(['rules', 'list']);
    expect(list.out, contains('${builtInRules.length} rules'));
    final json = await cli(['rules', 'list', '--json']);
    expect(jsonDecode(json.out), hasLength(builtInRules.length));
    final one = await cli(['rules', 'explain', 'fpg-fir-001']);
    expect(one.out, contains('Security rules allow public access'));
    expect(one.out, contains('Possible false positives'));
    expect((await cli(['rules', 'explain', 'x'])).code, 64);
    expect((await cli(['rules', 'explain'])).code, 64);
  });

  test('doctor, version and help', () async {
    final d = await cli(['doctor', '-p', clean.path]);
    expect(d.out, contains('[ok]      pub.dev is reachable'));
    expect(d.out, contains('flutter pub get'));
    expect((await cli(['doctor', '-p', '/none', '--offline'])).code, 66);
    expect((await cli(['version'])).out, startsWith('flutter_guard '));
    expect((await cli(['--version'])).code, 0);
    expect((await cli([])).out, contains('audit'));
    expect((await cli(['audit', '--help'])).out, contains('--offline'));
  });

  test('rules written in Dart run through the CLI', () async {
    final r = await cli(
      ['audit', '-p', clean.path, '--offline', '--rule', 'ACME-001'],
      extraRules: [
        Rule(
          const RuleInfo(
            id: 'ACME-001',
            title: 'Custom',
            module: AuditModule.custom,
            category: AuditCategory.codeQuality,
            severity: Severity.critical,
            why: 'because',
            fix: 'fix it',
          ),
          (context, report) => report.add('hello', path: 'lib/main.dart'),
        ),
      ],
    );
    expect(r.code, 1);
    expect(r.out, contains('hello'));
  });

  test('terminal output carries meaning without colour', () async {
    final r = await audit(bad);
    expect(r.out, isNot(contains('\x1B')));
    expect(r.out, contains(' CRITICAL '));
    final quiet = await audit(bad, ['--quiet']);
    expect('\n'.allMatches(quiet.out), hasLength(1));
    const plain = TerminalStyle(color: false, unicode: false);
    expect(plain.bar(50, length: 4), '##--');
    const color = TerminalStyle(color: true, unicode: true);
    expect(color.severity(Severity.high, 'x'), '\x1B[1;31mx\x1B[0m');
  });
}
