/// One test for each problem found in the pre-release review. Each of them
/// describes a way the tool could have given false confidence or been abused.
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import 'support.dart';

Map<String, String> _main(String code) => {
  ...androidApp,
  'lib/main.dart': code,
};

void main() {
  test('1. reports never leave the project through a linked folder', () async {
    final victim = writeFiles({'keep': ''});
    final dir = writeFiles({
      ...androidApp,
      'flutter_guard.yaml': 'version: 1\nreport:\n  formats: [json]\n',
    });
    Link('${dir.path}/build').createSync(victim.path);
    Link('${dir.path}/.github').createSync(victim.path);
    final r = await cli(['audit', '-p', dir.path, '--offline']);
    expect(r.code, ExitCodes.cannotWrite);
    final init = await cli(['init', '--force', '--github', '-p', dir.path]);
    expect(init.code, ExitCodes.cannotWrite);
    expect(victim.listSync().map((e) => p.basename(e.path)), ['keep']);
    expect(
      () => GuardConfig.parse('version: 1\nreport:\n  output_directory: lib/x'),
      throwsA(isA<ConfigException>()),
    );
  }, testOn: '!windows');

  test('2. only files git calls ignored are treated as ignored', () async {
    final outer = writeFiles({
      '.gitignore': 'vendor/\n',
      for (final e in _main("const t = '${Fake.github}';").entries)
        'vendor/app/${e.key}': e.value,
    });
    commit(outer);
    final r = await cli([
      'audit', '-p', '${outer.path}/vendor/app', '--offline', //
      '--rule', 'FPG-SEC-001',
    ]);
    expect(r.code, 1, reason: r.out);
  });

  test('3. local packages are scanned inside and named outside', () async {
    const accept =
        'void f(c) { c.badCertificateCallback = (a, b, d) => true; }';
    final inside = await check('FPG-SEC-011', {
      ...androidApp,
      'packages/api/lib/api.dart': accept,
    });
    expect(inside.findings.single.path, 'packages/api/lib/api.dart');
    final outside = await cli([
      'audit', '--offline', '-p',
      writeFiles({
        ...androidApp,
        'pubspec.yaml': '$minimalPubspec  api:\n    path: ../api\n',
      }).path, //
    ]);
    expect(outside.out, contains('were not scanned: api'));
    final empty = await check(
      'FPG-SEC-011',
      {...androidApp}..remove('lib/main.dart'),
    );
    expect(empty.status, CheckStatus.notApplicable);
  });

  group('4. hostile files finish quickly:', () {
    String fill(String unit) => unit * (900000 ~/ unit.length);
    final cases = {
      'blank lines': ('analysis_options.yaml', fill('\n')),
      'blank Dart': ('lib/main.dart', fill('\n')),
      'open calls': ('lib/main.dart', fill('print(\n')),
      'guards': ('lib/main.dart', fill('if (kDebugMode) x;print(token);\n')),
      'URLs': ('lib/main.dart', fill("'http://a.shop.in';\n")),
      'imports': ('lib/main.dart', fill("import 'a.dart'\n")),
      'tokens': ('lib/main.dart', fill("'${Fake.aws}'\n")),
      'random': ('lib/main.dart', fill('token = ')),
      'xcode': (
        'ios/Runner.xcodeproj/project.pbxproj',
        fill('isa = XCBuildConfiguration;\n'),
      ),
      'manifest': (
        'android/app/src/main/res/xml/net.xml',
        fill('<domain-config cleartextTrafficPermitted="true">'),
      ),
      'rules': (
        'firestore.rules',
        'service cloud.firestore {${fill('match /a {')}',
      ),
      'rules allow': (
        'firestore.rules',
        'service cloud.firestore ${fill('allow ')}',
      ),
      'functions': ('functions/src/index.ts', fill('onRequest(')),
      'ssl': ('android/app/src/main/kotlin/A.kt', fill('onReceivedSslError ')),
      'html': ('web/index.html', fill('<script ')),
      'comments': ('web/index.html', fill('<!-- ')),
      'overrides': (
        'android/app/src/main/res/xml/net.xml',
        fill('<debug-overrides '),
      ),
      'allow if': (
        'firestore.rules',
        'service cloud.firestore ${fill('allow read: if a')}',
      ),
      'callbacks': ('lib/main.dart', fill('badCertificateCallback = (')),
      'debug if': ('lib/main.dart', fill('if (kDebugMode ')),
      'pem': ('a.pem', fill('-----BEGIN ')),
      'braces': ('lib/main.dart', fill('{')),
      'usage': ('lib/main.dart', fill("p.setString('token', ")),
      'env': ('.env', fill('\n')),
      'one line': ('config.json', fill('a')),
      'secrets': ('config.json', fill('apiKey: ')),
    };
    cases.forEach((name, file) {
      test(name, () async {
        final dir = writeFiles({
          ...androidApp,
          'ios/Runner/Info.plist': plist(''),
          'android/app/src/main/AndroidManifest.xml': manifestPlain
              .replaceFirst(
                '<application',
                '<application android:networkSecurityConfig="@xml/net"',
              ),
          file.$1: file.$2,
        });
        final watch = Stopwatch()..start();
        final r = await cli([
          'audit',
          '-p',
          dir.path,
          '--offline',
          '-f',
          'json',
        ]);
        expect(jsonDecode(r.out), isNotNull);
        expect(watch.elapsed, lessThan(const Duration(seconds: 25)));
      });
    });
  });

  test('5. project text cannot control the terminal', () async {
    const esc = r'\e[2J\e[HScore 100/100';
    final dir = writeFiles({
      ...androidApp,
      'pubspec.yaml': minimalPubspec.replaceFirst('1.2.3+4', '"1.0.0$esc"'),
      'flutter_guard.yaml':
          'version: 1\ncustom_rules:\n  - id: ACME-1\n    title: "x$esc"\n    pattern: main\n',
    });
    for (final command in [
      ['audit', '-p', dir.path, '--offline', '--ci'],
      ['rules', 'list', '-p', dir.path],
      ['rules', 'explain', 'ACME-1', '-p', dir.path],
      ['doctor', '-p', dir.path, '--offline'],
    ]) {
      final r = await cli(command);
      expect(r.out + r.err, isNot(contains('\x1B')), reason: '$command');
    }
  });

  test('6. credentials in URLs are found but not printed', () async {
    final r = await check(
      'FPG-SEC-010',
      _main(
        "const a = 'http://Zk93hQp27LmX@api.shop.in/x';\n"
        "const b = 'http://admin:Zk93hQp27@api.shop.in';",
      ),
    );
    expect(r.findings, hasLength(2));
    for (final f in r.findings) {
      expect(f.message, contains('api.shop.in'));
      expect(f.message, isNot(contains('Zk93')));
    }
  });

  test('7. a debug guard covers only its own block', () async {
    for (final code in [
      'void a(){ if (!kDebugMode) return; }\n'
          'void b(c){ c.badCertificateCallback = (x, h, p) => true; }',
      'void b(c){ if (kDebugMode || allowBad) { c.badCertificateCallback = (x, h, p) => true; } }',
    ]) {
      final r = await check('FPG-SEC-011', _main(code));
      expect(r.findings, hasLength(1), reason: code);
    }
    final guarded = await check(
      'FPG-SEC-011',
      _main(
        'void b(c){ if (!kDebugMode) return; c.badCertificateCallback = (x, h, p) => true; }',
      ),
    );
    expect(guarded.findings, isEmpty);
  });

  test('8. looking up no package is not a pass', () async {
    Future<CheckResult> on(String lock) => check('FPG-DEP-020', {
      ...androidApp,
      'pubspec.lock': lock,
    }, pub: FakePub({}));
    const one = {'a': ('1.0.0', 'direct main')};
    final mirror = await on(lockfile(one, url: 'https://pub.mirror.in'));
    expect(mirror.status, CheckStatus.skipped);
    expect((await on(lockfile(one))).status, CheckStatus.passed);
  });

  test('9. keys without an extension and UTF-16 files are read', () async {
    final key = await check('FPG-SEC-002', {...androidApp, 'id_rsa': Fake.pem});
    expect(key.findings.single.path, 'id_rsa');

    final dir = writeFiles(androidApp);
    final text = "const t = '${Fake.stripe}';";
    File('${dir.path}/lib/wide.dart').writeAsBytesSync([
      0xFF, 0xFE, //
      for (final c in text.codeUnits) ...[c & 0xFF, c >> 8],
    ]);
    File('${dir.path}/lib/odd.dart').writeAsBytesSync([0, 1, 2]);
    final r = await cli(['audit', '-p', dir.path, '--offline', '--ci']);
    expect(r.out, contains('lib/wide.dart'));
    expect(r.out, contains('could not be read as text'));
    expect(r.out, contains('lib/odd.dart'));
  });

  test('10. deep nesting cannot switch the Dart rules off', () async {
    final r = await check('FPG-SEC-011', {
      ...androidApp,
      'lib/a.dart': r'"${' * 200000,
      'lib/z.dart':
          'void f(c) { c.badCertificateCallback = (a, b, d) => true; }',
    });
    expect(r.findings, hasLength(1));
  });

  test('10b. a check that fails to run is never exit code 0', () async {
    final dir = writeFiles({
      ...androidApp,
      'firebase.json': '{',
      '.firebaserc': '{',
    });
    final r = await cli([
      'audit', '-p', dir.path, '--offline', '--rule', 'FPG-FIR-012', //
    ]);
    expect(r.code, ExitCodes.incomplete);
  });

  test('11. exclusions are visible and can be ignored', () async {
    final dir = writeFiles({
      ..._main("const t = '${Fake.github}';"),
      'flutter_guard.yaml': 'version: 1\nexclude: ["lib/**"]\n',
    });
    final quiet = await cli(['audit', '-p', dir.path, '--offline', '--ci']);
    expect(quiet.out, contains('The configuration excludes'));
    final bare = await cli([
      'audit', '-p', dir.path, '--offline', '--ci', '--ignore-config', //
    ]);
    expect(bare.code, 1);
    expect(bare.out, contains('GitHub token'));
  });

  test('12. plugin checks are skipped when plugins cannot be read', () async {
    for (final rule in ['FPG-AND-007', 'FPG-AND-008', 'FPG-IOS-002']) {
      final r = await check(rule, {
        ...androidApp,
        'ios/Runner/Info.plist': plist(''),
        '.flutter-plugins-dependencies': jsonEncode({
          'plugins': {
            for (final platform in ['android', 'ios'])
              platform: [
                {'name': 'x', 'path': '/home/someone/else/x'},
              ],
          },
        }),
      });
      expect(r.status, CheckStatus.skipped, reason: rule);
    }
  });

  test('13. release and flavour manifests count, debug ones do not', () async {
    String manifest(String attributes) =>
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<uses-permission android:name="android.permission.INTERNET"/>'
        '<application $attributes/></manifest>';
    const open =
        'android:debuggable="true" android:usesCleartextTraffic="true"';
    for (final (folder, count) in [
      ('release', 1),
      ('prod', 1),
      ('debug', 0),
      ('prodDebug', 0),
    ]) {
      final files = {
        ...androidApp,
        'android/app/src/$folder/AndroidManifest.xml': manifest(open),
      };
      for (final rule in ['FPG-AND-001', 'FPG-AND-002']) {
        final r = await check(rule, files);
        expect(r.findings, hasLength(count), reason: '$rule $folder');
      }
    }
    final internet = await check('FPG-AND-009', {
      ...androidApp,
      ...resolved({}),
      'pubspec.yaml': '$minimalPubspec  http: ^1.0.0\n',
      'android/app/src/release/AndroidManifest.xml': manifest(''),
    });
    expect(internet.status, CheckStatus.passed);
  });

  test('14. a different key in the same place is a new finding', () async {
    Future<String> print_(String key) async => (await check(
      'FPG-SEC-001',
      _main("const k = '$key';"),
    )).findings.single.fingerprint;
    final other = Fake.github.split('').toList();
    other[10] = other[10] == 'a' ? 'b' : 'a';
    expect(await print_(Fake.github), await print_(Fake.github));
    expect(await print_(Fake.github), isNot(await print_(other.join())));
  });

  test('15. backslashes in globs are refused, not ignored', () {
    expect(
      () => GuardConfig.parse(
        'version: 1\nignore:\n  - rule: FPG-SEC-010\n    path: lib\\dev\\**\n    reason: Local device\n',
      ),
      throwsA(
        isA<ConfigException>().having(
          (e) => e.message,
          'message',
          contains('forward slashes'),
        ),
      ),
    );
  });

  group('Found by auditing real apps:', () {
    test('maxOf in targetSdk is understood', () async {
      Future<CheckStatus> on(String value) async =>
          (await check('FPG-AND-004', {
            ...androidApp,
            'android/app/build.gradle.kts': gradlePlain.replaceFirst(
              'targetSdk = 36',
              'targetSdk = $value',
            ),
          })).status;
      expect(await on('maxOf(36, flutter.unknownValue)'), CheckStatus.passed);
      expect(await on('maxOf(34, 35)'), CheckStatus.failed);
      expect(await on('maxOf(a, b)'), CheckStatus.manual);
    });

    test('native plugins are not called unused', () async {
      final r = await check(
        'FPG-DEP-007',
        {
          ...androidApp,
          ...resolved({'analytics_plugin': {}}),
          'pubspec.yaml':
              '$minimalPubspec  gma_mediation_unity: ^1.0.0\n'
              '  analytics_plugin: ^1.0.0\n  plain: ^1.0.0\n',
        },
        pluginsFor: ['analytics_plugin'],
      );
      expect(r.findings.map((f) => f.severity), [Severity.info, Severity.low]);
      expect(r.findings.first.fix, isNot(contains('pub remove')));
    });

    test('a signing password gets advice about signing', () async {
      final r = await check('FPG-SEC-003', {
        ...androidApp,
        'android/gradle.properties': 'MY_KEYSTORE_PASSWORD=Xy7pq2Lm9',
      });
      expect(r.findings.single.severity, Severity.medium);
      expect(r.findings.single.fix, contains('key.properties'));
      expect(r.findings.single.fix, isNot(contains('dart-define')));
    });

    test('Firebase keys in a dart-define file are identifiers', () async {
      final r = await check('FPG-SEC-007', {
        ...androidApp,
        'env/dev.json':
            '{"FIREBASE_API_KEY": "${Fake.google}", "FIREBASE_APP_ID": "1"}',
        'env/maps.json': '{"MAPS_KEY": "${Fake.google}"}',
      });
      expect(r.findings.single.path, 'env/maps.json');
    });

    test('a .gitignore next to the .env file counts', () async {
      final r = await check('FPG-CFG-001', {
        ...androidApp,
        '.gitignore':
            '.dart_tool/\nbuild/\nkey.properties\n*.jks\n*.keystore\n',
        'functions/.gitignore': '.env*\n',
        'functions/.env.local': 'A=1',
      });
      expect(r.findings, isEmpty);
    });

    test('--platform keeps the list of what was not verified', () async {
      final dir = writeFiles({
        ...androidApp,
        'ios/Runner/Info.plist': plist(''),
      });
      final r = await cli([
        'audit', '-p', dir.path, '--offline', '--platform', 'android', //
      ]);
      expect(r.out, contains('Permissions in the final merged manifest'));
      expect(r.out, isNot(contains('App Store Connect')));
    });

    test('--platform also limits the launcher icon check', () async {
      final sdk = Platform.environment['FLUTTER_ROOT'];
      if (sdk == null) return markTestSkipped('Needs FLUTTER_ROOT');
      final dir = writeFiles({
        ...androidApp,
        'web/index.html': '<html></html>',
      });
      const icon = 'mipmap-xxxhdpi/ic_launcher.png';
      final target = File('${dir.path}/android/app/src/main/res/$icon');
      target.parent.createSync(recursive: true);
      File(
        '$sdk/packages/flutter_tools/templates/app/android.tmpl/app/src/main/res/$icon',
      ).copySync(target.path);
      Future<int> on(String platform) async => (await cli([
        'audit', '-p', dir.path, '--offline', //
        '--rule', 'FPG-REL-002', '--platform', platform,
      ])).code;
      expect(await on('android'), 1);
      expect(await on('web'), 0);
    });
  });
}
