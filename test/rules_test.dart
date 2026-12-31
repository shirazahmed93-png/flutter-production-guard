import 'dart:convert';
import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';
import 'package:flutter_production_guard/src/dependencies/dependency_rules.dart';
import 'package:flutter_production_guard/src/security/code_rules.dart';
import 'package:test/test.dart';

import 'support.dart';

/// Rules that have at least one test in which they must report something.
final _proven = <String>{};

typedef _Files = Map<String, String>;

void main() {
  /// [rule] must report on [bad] and stay silent on [good].
  void rule(
    String id,
    String name, {
    required _Files bad,
    required _Files good,
    Severity? severity,
    int? count,
    String? contains,
    bool git = false,
    List<String> pluginsFor = const [],
    String platform = 'android',
    DateTime? now,
    FakePub Function()? pub,
    String? config,
  }) {
    _proven.add(id);
    test('$id reports $name', () async {
      final r = await check(
        id,
        bad,
        git: git,
        pluginsFor: pluginsFor,
        platform: platform,
        now: now,
        pub: pub?.call(),
        config: config,
      );
      expect(r.status, CheckStatus.failed, reason: r.note);
      if (count != null) expect(r.findings, hasLength(count));
      if (severity != null) expect(r.findings.first.severity, severity);
      if (contains != null) {
        expect(
          r.findings.map((f) => f.message).join('\n'),
          stringContainsInOrder([contains]),
        );
      }
    });
    test('$id accepts the fixed version of $name', () async {
      final r = await check(
        id,
        good,
        git: git,
        pluginsFor: pluginsFor,
        platform: platform,
        now: now,
        pub: pub?.call(),
        config: config,
      );
      expect(r.findings.map((f) => f.message), isEmpty);
      expect(r.status, isNot(CheckStatus.error), reason: r.note);
    });
  }

  _Files app(_Files files, {String deps = ''}) => {
    ...androidApp,
    'pubspec.yaml': '$minimalPubspec$deps',
    ...files,
  };
  _Files main_(String code, {String deps = ''}) =>
      app({'lib/main.dart': code}, deps: deps);
  _Files gradle(String text) => app({'android/app/build.gradle.kts': text});
  _Files manifest(String text) =>
      app({'android/app/src/main/AndroidManifest.xml': text});
  _Files ios(String body, [_Files more = const {}]) =>
      app({'ios/Runner/Info.plist': plist(body), ...more});

  group('security', () {
    rule(
      'FPG-SEC-001',
      'a provider token',
      bad: main_("const t = '${Fake.github}';"),
      good: main_("const t = String.fromEnvironment('T');"),
      severity: Severity.critical,
      count: 1,
    );
    test('FPG-SEC-001 finds every provider format', () async {
      for (final secret in [Fake.aws, Fake.github, Fake.stripe, Fake.slack]) {
        final r = await check('FPG-SEC-001', main_("const t = '$secret';"));
        expect(r.findings, hasLength(1));
      }
    });
    test('FPG-SEC-001 leaves ignored files alone', () async {
      final files = app({
        '.gitignore': 'secrets.json\n',
        'secrets.json': '{"t": "${Fake.stripe}"}',
      });
      final r = await check('FPG-SEC-001', files, git: true);
      expect(r.findings, isEmpty);
      final open = await check(
        'FPG-SEC-001',
        {...files}..remove('.gitignore'),
        git: true,
      );
      expect(open.findings.single.message, contains('committed to git'));
    });
    test('FPG-SEC-001 is milder in tests', () async {
      final r = await check(
        'FPG-SEC-001',
        app({'test/a_test.dart': "const t = '${Fake.stripe}';"}),
      );
      expect(r.findings.single.severity, Severity.high);
      expect(r.findings.single.confidence, Confidence.medium);
    });
    rule(
      'FPG-SEC-002',
      'a PEM private key',
      bad: app({'assets/server.pem': Fake.pem}),
      // Code that recognises keys is not a key.
      good: main_("const header = '-----BEGIN ${'PRIVATE'} KEY-----';"),
      severity: Severity.critical,
    );
    rule(
      'FPG-SEC-003',
      'a literal in a secret variable',
      bad: main_("final apiSecret = '${Fake.generic}';"),
      good: main_('''
final apiSecret = const String.fromEnvironment('API_SECRET');
const accessTokenKey = 'access_token_storage_key_v2';
const apiSecret2 = 'YOUR_API_SECRET_HERE_123';
final passwordHint = 'At least 8 characters 1 digit';
final token = '\${prefix}4f8a9b2c7d1e6f3a';
const secretKey = 'settings.secret.key';
'''),
      severity: Severity.high,
      count: 1,
    );
    test('FPG-SEC-003 reads maps, JSON and properties', () async {
      final r = await check(
        'FPG-SEC-003',
        app({
          'lib/a.dart': "final m = {'client_secret': '${Fake.generic}'};",
          'config.json': '{"apiKey": "${Fake.generic}"}',
          'gradle.properties': 'auth.token=${Fake.generic}',
        }),
      );
      expect(r.findings.map((f) => f.path), [
        'config.json',
        'gradle.properties',
        'lib/a.dart',
      ]);
    });
    rule(
      'FPG-SEC-004',
      'a committed keystore',
      git: true,
      bad: app({'android/upload.jks': 'binary', 'android/key.properties': ''}),
      good: app({
        'android/upload.jks': 'binary',
        '.gitignore': '*.jks\nkey.properties\n',
      }),
      severity: Severity.critical,
      count: 2,
    );
    test('FPG-SEC-004 says when git state is unknown', () async {
      final r = await check('FPG-SEC-004', app({'android/a.jks': 'x'}));
      expect(r.findings.single.severity, Severity.low);
      expect(r.findings.single.message, contains('not a git repository'));
      // Deleting the only copy of a key can end a published app.
      expect(r.findings.single.fix, startsWith('Never delete your only copy'));
    });
    rule(
      'FPG-SEC-005',
      'a committed .env',
      git: true,
      bad: app({'.env': 'API_TOKEN=abc\nURL=x\n'}),
      good: app({
        '.gitignore': '.env\n',
        '.env': 'API_TOKEN=abc\n',
        '.env.example': 'API_TOKEN=\n',
      }),
      severity: Severity.high,
      contains: '2 variable(s)',
    );
    rule(
      'FPG-SEC-006',
      'a bundled .env',
      bad: app({
        'assets/cfg/.env': 'A=1',
      }, deps: '\nflutter:\n  assets:\n    - assets/cfg/\n    - .env\n'),
      good: app({
        'assets/img/a.png': '',
      }, deps: '\nflutter:\n  assets:\n    - assets/img/\n'),
      severity: Severity.high,
      count: 2,
    );
    rule(
      'FPG-SEC-007',
      'a Google key in Dart',
      bad: main_("const mapsKey = '${Fake.google}';"),
      good: app({
        'lib/firebase_options.dart': "const apiKey = '${Fake.google}';",
        'android/app/google-services.json': '{"k": "${Fake.google}"}',
        'web/index.html':
            '<script>x={apiKey:"${Fake.google}",messagingSenderId:"1"}</script>',
      }),
      severity: Severity.medium,
    );
    rule(
      'FPG-SEC-010',
      'plain HTTP',
      bad: main_("final u = Uri.parse('http://api.shop.in/v1');"),
      good: main_('''
// http://commented.out.com
final a = 'https://api.shop.in';
final b = 'http://localhost:8080';
final c = 'http://10.0.2.2:3000';
final d = 'http://www.w3.org/2000/svg';
final e = 'http://\$host/path';
'''),
      count: 1,
    );
    rule(
      'FPG-SEC-011',
      'a blanket certificate override',
      bad: main_(
        'void f(c) { c.badCertificateCallback = (cert, host, port) => true; }',
      ),
      good: main_('''
void f(c) {
  c.badCertificateCallback = (cert, host, port) => pins.contains(cert);
  if (kDebugMode) {
    c.badCertificateCallback = (cert, host, port) => true;
  }
  assert(() { c.badCertificateCallback = (a, b, d) => true; return true; }());
}
'''),
      severity: Severity.critical,
      count: 1,
    );
    rule(
      'FPG-SEC-012',
      'unsafe WebView settings',
      bad: app({
        'lib/main.dart': 'final s = S(allowUniversalAccessFromFileURLs: true);',
        'android/app/src/main/kotlin/W.kt':
            'override fun onReceivedSslError(v: V, h: H) { h.proceed() }',
      }),
      good: app({
        'lib/main.dart':
            'final s = S(allowUniversalAccessFromFileURLs: false);',
        'android/app/src/main/kotlin/W.kt':
            'override fun onReceivedSslError(v: V, h: H) { h.cancel() }',
      }),
      count: 2,
    );
    rule(
      'FPG-SEC-013',
      'a logged token',
      bad: main_(r'''
void main() {
  print('user token: $accessToken');
  debugPrint(user.password);
  log.info("$jwt");
}
'''),
      good: main_(r'''
void main() {
  print('The token was refreshed');
  print('has token: ${token != null}');
  print(token.length);
  debugPrint(kOptionPassword);
  if (kDebugMode) print(token);
  showDialog(token);
}
'''),
      count: 3,
    );
    rule(
      'FPG-SEC-014',
      'a token in shared preferences',
      bad: main_(
        "void f(p) { p.setString('access_token', t); p.setString(kKeys.jwtKey, t); }",
        deps: '  shared_preferences: ^2.0.0\n',
      ),
      good: main_(
        "void f(p) { p.setString('theme', t); p.setString('fcm_token', t); }",
        deps: '  shared_preferences: ^2.0.0\n',
      ),
      count: 2,
    );
    rule(
      'FPG-SEC-015',
      'a token from Random()',
      bad: main_('String makeToken() { return "\${Random().nextInt(9)}"; }'),
      good: main_(
        'String makeToken() => gen(Random.secure()); final c = Random();',
      ),
    );
    rule(
      'FPG-SEC-016',
      'debug painting',
      bad: main_('void main() { debugPaintSizeEnabled = true; }'),
      good: main_(
        'void main() { if (kDebugMode) debugPaintSizeEnabled = true; '
        'timeDilation = 1.0; }',
      ),
      count: 1,
    );
    rule(
      'FPG-CFG-001',
      'missing ignore entries',
      bad: app({'.gitignore': 'build/\n'}),
      good: app({
        '.gitignore':
            '.dart_tool/\n/build/\nkey.properties\n**/*.jks\n**/*.keystore\n',
      }),
      contains: '*.jks',
    );
  });

  group('firebase', () {
    String firestore(String body) =>
        'rules_version = "2";\nservice cloud.firestore {\n'
        ' match /databases/{database}/documents {\n$body\n }\n}\n';
    _Files rules(String body) => app({'firestore.rules': firestore(body)});

    rule(
      'FPG-FIR-001',
      'public rules',
      bad: rules('match /{document=**} { allow read, write: if true; }'),
      good: rules('''
// allow read, write: if true;
function isOwner() { return request.auth.uid == uid; }
match /users/{uid} { allow read, write: if isOwner(); }
'''),
      severity: Severity.critical,
      count: 1,
    );
    test('FPG-FIR-001 grades by what is exposed', () async {
      final r = await check(
        'FPG-FIR-001',
        rules('''
match /news/{id} { allow read; }
match /contact/{id} { allow create: if true; }
match /all/{id} { allow write: if open(); }
function open() { return true; }
'''),
      );
      expect(r.findings.map((f) => f.severity), [
        Severity.medium,
        Severity.high,
        Severity.critical,
      ]);
      expect(r.findings.last.message, contains('/all/{id}'));
      expect(r.findings.map((f) => f.line), [4, 5, 6]);
    });
    test('FPG-FIR-001 covers Storage', () async {
      final r = await check(
        'FPG-FIR-001',
        app({
          'storage.rules':
              'service firebase.storage { match /b/{bucket}/o { '
              'match /{allPaths=**} { allow read, write; } } }',
        }),
      );
      expect(r.findings.single.message, startsWith('Storage'));
    });
    const testMode =
        'match /{document=**} { allow read, write: if request.time < timestamp.date(2027, 1, 20); }';
    rule(
      'FPG-FIR-002',
      'test mode',
      bad: rules(testMode),
      good: rules(
        'match /a/{b} { allow read: if request.auth != null && request.time < timestamp.date(2027, 1, 20); }',
      ),
      severity: Severity.critical,
      contains: '2027-01-20',
    );
    test('FPG-FIR-002 knows when test mode has ended', () async {
      final r = await check(
        'FPG-FIR-002',
        rules(testMode),
        now: DateTime.utc(2027, 3),
      );
      expect(r.findings.single.severity, Severity.high);
      expect(r.findings.single.message, contains('deny'));
    });
    rule(
      'FPG-FIR-003',
      'signed-in access to everything',
      bad: rules('''
function signedIn() { return request.auth != null; }
match /{document=**} { allow read, write: if signedIn(); }
'''),
      good: rules(
        'match /posts/{id} { allow read: if request.auth != null; '
        'allow write: if request.auth.uid == resource.data.owner; }',
      ),
      severity: Severity.high,
    );
    rule(
      'FPG-FIR-004',
      'open Realtime Database rules',
      bad: app({
        'database.rules.json':
            '{ // dev\n "rules": {\n'
            '  ".read": true,\n  ".write": "true"\n } }',
      }),
      good: app({
        'database.rules.json':
            '{"rules": {"u": {"\$uid": {".read": "auth.uid === \$uid"}}}}',
      }),
      count: 2,
    );
    final account = jsonEncode({
      'type': 'service_account',
      'private_key': Fake.pem,
    });
    rule(
      'FPG-FIR-005',
      'a service account key',
      bad: app({'tool/admin.json': account}),
      good: app({'tool/admin.json': '{"type": "service_account_docs"}'}),
      severity: Severity.critical,
    );
    test('a service account is reported once, by the specific rule', () async {
      final files = app({'tool/admin.json': account});
      expect((await check('FPG-SEC-002', files)).findings, isEmpty);
    });
    rule(
      'FPG-FIR-006',
      'missing rules files',
      bad: app({
        'firebase.json': '{"firestore": {"rules": "fs.rules"}}',
      }, deps: '  cloud_firestore: ^6.0.0\n'),
      good: app({
        'firestore.rules': firestore(''),
        'firebase.json': '{"firestore": {"rules": "firestore.rules"}}',
      }, deps: '  cloud_firestore: ^6.0.0\n'),
      count: 2,
    );
    _Files node(int v) =>
        app({'functions/package.json': '{"engines": {"node": "$v"}}'});
    rule(
      'FPG-FIR-007',
      'a decommissioned Node.js',
      bad: node(20),
      good: node(24),
      severity: Severity.high,
      contains: '2026-10-30',
    );
    test('FPG-FIR-007 warns before the decommission date', () async {
      final r = await check(
        'FPG-FIR-007',
        node(22),
        now: DateTime.utc(2027, 6),
      );
      expect(r.findings.single.severity, Severity.medium);
    });
    rule(
      'FPG-FIR-008',
      'an open HTTP function',
      bad: app({
        'functions/src/index.ts':
            'export const x = onRequest((req, res) => { res.send(1) })',
      }),
      good: app({
        'functions/src/index.ts':
            'export const x = onRequest(async (req, res) => { await getAuth().verifyIdToken(t) })',
      }),
    );
    const appCheck =
        '  cloud_firestore: ^6.0.0\n  firebase_app_check: ^0.4.0\n';
    rule(
      'FPG-FIR-009',
      'the App Check debug provider',
      bad: main_(
        'void main() { FirebaseAppCheck.instance.activate(androidProvider: AndroidProvider.debug); }',
        deps: appCheck,
      ),
      good: main_(
        'void main() { FirebaseAppCheck.instance.activate(androidProvider: '
        'kDebugMode ? AndroidProvider.debug : AndroidProvider.playIntegrity); }',
        deps: appCheck,
      ),
      severity: Severity.high,
    );
    test('FPG-FIR-009 notices missing and inactive App Check', () async {
      final missing = await check(
        'FPG-FIR-009',
        main_('void main() {}', deps: '  cloud_firestore: ^6.0.0\n'),
      );
      expect(missing.findings.single.severity, Severity.low);
      final inactive = await check(
        'FPG-FIR-009',
        main_('void main() {}', deps: appCheck),
      );
      expect(inactive.findings.single.message, contains('never called'));
    });
    const firebase = '  firebase_core: ^4.0.0\n';
    rule(
      'FPG-FIR-010',
      'an unguarded emulator',
      bad: main_(
        "void main() { FirebaseFirestore.instance.useFirestoreEmulator('localhost', 8080); }",
        deps: firebase,
      ),
      good: main_(
        "void main() { if (kDebugMode) { FirebaseFirestore.instance.useFirestoreEmulator('localhost', 8080); } }",
        deps: firebase,
      ),
      severity: Severity.high,
    );
    String services(String project, String package) => jsonEncode({
      'project_info': {'project_id': project},
      'client': [
        {
          'client_info': {
            'android_client_info': {'package_name': package},
          },
        },
      ],
    });
    rule(
      'FPG-FIR-011',
      'configuration from two projects',
      bad: app({
        'android/app/google-services.json': services('prod', 'app.other'),
        'lib/firebase_options.dart': "projectId: 'staging'",
      }),
      good: app({
        'android/app/google-services.json': services('prod', 'app.demo'),
        'lib/firebase_options.dart': "projectId: 'prod'",
      }),
      count: 2,
    );
    rule(
      'FPG-FIR-012',
      'a single environment',
      bad: app({'.firebaserc': '{"projects": {"default": "p"}}'}),
      good: app({'.firebaserc': '{"projects": {"dev": "p-dev", "prod": "p"}}'}),
      severity: Severity.info,
    );
  });

  group('dependencies', () {
    rule(
      'FPG-DEP-001',
      'an uncommitted lockfile',
      git: true,
      bad: app({'.gitignore': 'pubspec.lock\n', 'pubspec.lock': lockfile({})}),
      good: app({'pubspec.lock': lockfile({})}),
    );
    rule(
      'FPG-DEP-002',
      'a stale lockfile',
      bad: app({
        'pubspec.lock': lockfile({'http': ('0.13.0', 'direct main')}),
      }, deps: '  http: ^1.0.0\n  dio: ^5.0.0\n'),
      good: app({
        'pubspec.lock': lockfile({
          'flutter': ('0.0.0', 'direct main'),
          'http': ('1.2.0', 'direct main'),
        }),
      }, deps: '  http: ^1.0.0\n'),
      contains: 'locked at 0.13.0',
    );
    rule(
      'FPG-DEP-003',
      'an override',
      bad: app({}, deps: '\ndependency_overrides:\n  http: ^1.0.0\n'),
      good: app({}),
    );
    rule(
      'FPG-DEP-004',
      'open constraints',
      bad: app({}, deps: '  a: any\n  b: ">=1.0.0"\n  c:\n'),
      good: app(
        {},
        deps:
            '  a: ^1.0.0\n  intl: any\n  o: any\n'
            '\ndependency_overrides:\n  o: 1.0.0\n',
      ),
      count: 3,
    );
    rule(
      'FPG-DEP-005',
      'a moving git dependency',
      bad: app({}, deps: '  a:\n    git: http://git.shop.in/a.git\n'),
      good: app(
        {},
        deps:
            '  a:\n    git:\n      url: https://git.shop.in/a.git\n'
            '      ref: 0123456789abcdef0123456789abcdef01234567\n',
      ),
      count: 2,
      severity: Severity.high,
    );
    rule(
      'FPG-DEP-006',
      'an SDK range without null safety',
      bad: app({
        'pubspec.yaml':
            'name: demo\nenvironment:\n  sdk: ">=2.7.0 <3.0.0"\ndependencies:\n  flutter:\n    sdk: flutter\n',
      }),
      good: app({}),
    );
    rule(
      'FPG-DEP-007',
      'an unused package',
      bad: app({}, deps: '  dio: ^5.0.0\n'),
      good: main_(
        "import 'package:dio/dio.dart';\nvoid main() {}",
        deps: '  dio: ^5.0.0\n  cupertino_icons: ^1.0.0\n',
      ),
    );
    rule(
      'FPG-DEP-008',
      'a misplaced tool',
      bad: app({}, deps: '  build_runner: ^2.0.0\n'),
      good: app({}, deps: '\ndev_dependencies:\n  build_runner: ^2.0.0\n'),
    );
    rule(
      'FPG-DEP-009',
      'a GPL package',
      bad: app({
        ...resolved({
          'copyleft': {
            'LICENSE': 'GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007',
          },
        }),
      }),
      good: app({
        ...resolved({
          'nice': {
            'LICENSE': 'Permission is hereby granted, free of charge, to any',
          },
        }),
      }),
      contains: 'GPL-3.0',
    );
    final lock = lockfile({
      'http': ('0.13.0', 'direct main'),
      'old': ('1.0.0', 'transitive'),
      'pulled': ('2.0.0', 'direct main'),
    });
    final safe = lockfile({'http': ('1.0.0', 'direct main')});
    FakePub pub() => FakePub(
      {
        'http': FakePub.package('http', '1.0.0', advisories: true),
        'old': FakePub.package(
          'old',
          '1.0.0',
          discontinued: true,
          replacedBy: 'new_one',
        ),
        'pulled': FakePub.package('pulled', '2.0.1', retracted: {'2.0.0'}),
      },
      advisoryJson: {
        'http': [
          {
            'id': 'GHSA-test',
            'aliases': ['CVE-2020-1'],
            'summary': 'header injection',
            'severity': [
              {
                'type': 'CVSS_V3',
                'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
              },
            ],
            'affected': [
              {
                'package': {'ecosystem': 'Pub', 'name': 'http'},
                'ranges': [
                  {
                    'type': 'ECOSYSTEM',
                    'events': [
                      {'introduced': '0'},
                      {'fixed': '0.13.3'},
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
    );
    for (final (id, what, text) in [
      ('FPG-DEP-020', 'an advisory', 'CVSS 6.1'),
      ('FPG-DEP-021', 'a discontinued package', 'new_one'),
      ('FPG-DEP-022', 'a retracted version', '2.0.0 was retracted'),
      ('FPG-DEP-023', 'a major version gap', 'latest stable 1.0.0'),
    ]) {
      rule(
        id,
        what,
        pub: pub,
        bad: app({'pubspec.lock': lock}),
        good: app({'pubspec.lock': safe}),
        count: 1,
        contains: text,
      );
    }
    test('online rules are skipped, not passed, when offline', () async {
      final files = app({'pubspec.lock': lock});
      final offline = await check('FPG-DEP-020', files);
      expect(offline.status, CheckStatus.skipped);
      final broken = await check(
        'FPG-DEP-020',
        files,
        pub: FakePub({}, fail: true),
      );
      expect(broken.status, CheckStatus.skipped);
      expect(broken.note, contains('could not be reached'));
    });
    test('packages from private servers are never looked up', () async {
      final api = pub();
      await check(
        'FPG-DEP-020',
        app({
          'pubspec.lock': lockfile({
            'secret_project': ('1.0.0', 'direct main'),
          }, url: 'https://pub.corp.in'),
        }),
        pub: api,
      );
      expect(api.asked, isEmpty);
    });
    test('licence detection', () {
      String of(String text) =>
          detectLicense(writeFiles({'LICENSE': text}).path);
      expect(of('Apache License\nVersion 2.0'), 'Apache-2.0');
      expect(of('GNU AFFERO GENERAL PUBLIC LICENSE'), 'AGPL-3.0');
      expect(of('GNU LESSER GENERAL PUBLIC LICENSE'), 'LGPL');
      expect(of('Mozilla Public License Version 2.0'), 'MPL-2.0');
      expect(
        of(
          'Redistribution and use in source and binary forms ... Neither the name of',
        ),
        'BSD-3-Clause',
      );
      expect(of('All rights reserved'), 'unrecognised');
      expect(detectLicense(writeFiles({}).path), 'not found');
    });
  });

  group('android', () {
    rule(
      'FPG-AND-001',
      'a debuggable release',
      bad: app({
        'android/app/src/main/AndroidManifest.xml': manifestPlain.replaceFirst(
          '<application',
          '<application android:debuggable="true"',
        ),
        'android/app/build.gradle.kts': gradlePlain.replaceFirst(
          'release {',
          'release { isDebuggable = true;',
        ),
      }),
      good: gradle(
        gradlePlain.replaceFirst(
          'release {',
          'debug { isDebuggable = true }\n release {',
        ),
      ),
      severity: Severity.critical,
      count: 2,
    );
    rule(
      'FPG-AND-002',
      'cleartext traffic',
      bad: manifest(
        manifestPlain.replaceFirst(
          '<application',
          '<application android:usesCleartextTraffic="true"',
        ),
      ),
      good: app({}),
      severity: Severity.high,
    );
    _Files network(String xml) => app({
      'android/app/src/main/AndroidManifest.xml': manifestPlain.replaceFirst(
        '<application',
        '<application android:networkSecurityConfig="@xml/net"',
      ),
      'android/app/src/main/res/xml/net.xml': xml,
    });
    test('FPG-AND-002 separates one host from every host', () async {
      final r = await check(
        'FPG-AND-002',
        network(
          '<network-security-config><base-config cleartextTrafficPermitted="true"/>'
          '<domain-config cleartextTrafficPermitted="true"><domain>old.shop.in</domain></domain-config>'
          '<domain-config cleartextTrafficPermitted="true"><domain>localhost</domain></domain-config>'
          '</network-security-config>',
        ),
      );
      expect(r.findings.map((f) => f.severity), [Severity.high, Severity.low]);
    });
    rule(
      'FPG-AND-003',
      'trusted user certificates',
      bad: network(
        '<network-security-config><base-config><trust-anchors>'
        '<certificates src="user"/></trust-anchors></base-config></network-security-config>',
      ),
      good: network(
        '<network-security-config><debug-overrides><trust-anchors>'
        '<certificates src="user"/></trust-anchors></debug-overrides></network-security-config>',
      ),
    );
    rule(
      'FPG-AND-004',
      'a low target API',
      bad: gradle(gradlePlain.replaceFirst('targetSdk = 36', 'targetSdk = 35')),
      good: app({}),
      contains: 'requires 36',
    );
    test('FPG-AND-004 follows the calendar', () async {
      final files = gradle(
        gradlePlain.replaceFirst('targetSdk = 36', 'targetSdk = 35'),
      );
      final before = await check(
        'FPG-AND-004',
        files,
        now: DateTime.utc(2026, 8, 30),
      );
      expect(before.status, CheckStatus.passed);
      final after = await check(
        'FPG-AND-004',
        files,
        now: DateTime.utc(2026, 8, 31),
      );
      expect(after.status, CheckStatus.failed);
    });
    test('FPG-AND-004 asks for a person when it cannot resolve', () async {
      final r = await check(
        'FPG-AND-004',
        gradle(gradlePlain.replaceFirst('= 36', '= rootProject.extra["t"]')),
      );
      expect(r.status, CheckStatus.manual);
    });
    rule(
      'FPG-AND-005',
      'debug signing',
      bad: gradle(
        gradlePlain.replaceFirst('getByName("release")', 'getByName("debug")'),
      ),
      good: gradle(
        gradlePlain.replaceFirst(
          'signingConfigs.getByName("release")',
          'if (hasKey) signingConfigs.getByName("release") else signingConfigs.getByName("debug")',
        ),
      ),
    );
    test('FPG-AND-005 reads Groovy and ignores comments', () async {
      Future<CheckResult> groovy(String line) => check(
        'FPG-AND-005',
        {...app({})}
          ..remove('android/app/build.gradle.kts')
          ..['android/app/build.gradle'] =
              'android {\n buildTypes {\n  release {\n   $line\n  }\n }\n}',
      );
      expect(
        (await groovy('signingConfig signingConfigs.debug')).status,
        CheckStatus.failed,
      );
      expect(
        (await groovy(
          '// signingConfig signingConfigs.debug\n   signingConfig signingConfigs.release',
        )).status,
        CheckStatus.passed,
      );
      expect((await groovy('')).status, CheckStatus.manual);
    });
    _Files signing(String store) => gradle(
      gradlePlain.replaceFirst(
        '    buildTypes',
        '    signingConfigs {\n create("release") {\n storePassword = $store\n } }\n    buildTypes',
      ),
    );
    rule(
      'FPG-AND-006',
      'a password in Gradle',
      bad: signing('"hunter2horse"'),
      good: signing('props["storePassword"] as String'),
      severity: Severity.critical,
    );
    _Files plugin(String permission, {String app_ = ''}) => app({
      'android/app/src/main/AndroidManifest.xml': manifestPlain
          .replaceFirst('<application', '$app_\n<application')
          .replaceFirst(
            'xmlns:android=',
            'xmlns:tools="http://schemas.android.com/tools" xmlns:android=',
          ),
      ...resolved({
        'nosy': {
          'android/src/main/AndroidManifest.xml':
              '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
              '<uses-permission android:name="android.permission.$permission"/></manifest>',
        },
      }),
    });
    const remove =
        '<uses-permission android:name="android.permission.READ_SMS" tools:node="remove"/>';
    rule(
      'FPG-AND-007',
      'a restricted permission from a plugin',
      pluginsFor: ['nosy'],
      bad: plugin('READ_SMS'),
      good: plugin('READ_SMS', app_: remove),
      severity: Severity.high,
      contains: 'added by the plugin nosy',
    );
    test('FPG-AND-007 is milder for your own manifest', () async {
      final r = await check(
        'FPG-AND-007',
        manifest(
          manifestPlain.replaceFirst(
            '<application',
            '<uses-permission android:name="android.permission.READ_SMS"/>\n<application',
          ),
        ),
      );
      expect(r.findings.single.severity, Severity.medium);
      expect(r.findings.single.line, 2);
      expect(r.note, contains('pub get'));
    });
    rule(
      'FPG-AND-008',
      'a sensitive permission from a plugin',
      pluginsFor: ['nosy'],
      bad: plugin('CAMERA'),
      good: plugin(
        'CAMERA',
        app_: '<uses-permission android:name="android.permission.CAMERA"/>',
      ),
    );
    final internet = {
      ...plugin('VIBRATE'),
      'pubspec.yaml': '$minimalPubspec  http: ^1.0.0\n',
    };
    rule(
      'FPG-AND-009',
      'no INTERNET permission in release',
      pluginsFor: ['nosy'],
      bad: internet,
      good: {...plugin('INTERNET'), 'pubspec.yaml': internet['pubspec.yaml']!},
    );
    rule(
      'FPG-AND-010',
      'a placeholder ID',
      bad: gradle(
        gradlePlain.replaceFirst(
          'applicationId = "app.demo"',
          'applicationId = "com.example.demo"',
        ),
      ),
      good: app({}),
    );
    _Files activity(String package) => app({
      'android/app/src/main/kotlin/MainActivity.kt':
          'package $package\nclass MainActivity',
    });
    rule(
      'FPG-AND-011',
      'a moved MainActivity',
      bad: activity('com.example.old'),
      good: activity('app.demo'),
    );
    _Files component(String xml) => manifest(
      manifestPlain.replaceFirst('</application>', '$xml</application>'),
    );
    rule(
      'FPG-AND-012',
      'exported components',
      bad: component(
        '<service android:name=".Sync" android:exported="true"/>'
        '<receiver android:name=".R"><intent-filter><action android:name="x"/></intent-filter></receiver>',
      ),
      good: component(
        '<service android:name=".Sync" android:exported="false"/>'
        '<receiver android:name=".Widget" android:exported="true"><intent-filter>'
        '<action android:name="android.appwidget.action.APPWIDGET_UPDATE"/></intent-filter></receiver>',
      ),
      count: 2,
    );
    rule(
      'FPG-AND-013',
      'unrestricted backup',
      bad: manifest(
        manifestPlain.replaceFirst(' android:allowBackup="false"', ''),
      ),
      good: app({}),
    );
    rule(
      'FPG-AND-014',
      'shrinking switched off',
      bad: gradle(
        gradlePlain.replaceFirst(
          'release {',
          'release { isMinifyEnabled = false;',
        ),
      ),
      good: app({}),
    );
    rule(
      'FPG-AND-015',
      'jcenter',
      bad: app({'android/build.gradle': 'repositories {\n  jcenter()\n}'}),
      good: app({'android/build.gradle': '// jcenter()\nmavenCentral()'}),
    );
    rule(
      'FPG-AND-016',
      'a fixed version',
      bad: gradle(
        gradlePlain
            .replaceFirst('flutter.versionCode', '12')
            .replaceFirst('flutter.versionName', '"1.2"'),
      ),
      good: app({}),
      count: 2,
    );
  });

  group('apple', () {
    rule(
      'FPG-IOS-001',
      'ATS switched off',
      bad: ios(
        '<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>',
      ),
      good: ios(
        '<key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>',
      ),
    );
    final camera = resolved({
      'cam_ios': {
        'ios/Classes/P.swift': 'AVCaptureDevice.default(for: .video)',
      },
      'permission_handler_apple': {'ios/P.swift': 'CNContactStore()'},
    });
    rule(
      'FPG-IOS-002',
      'a usage description a plugin needs',
      pluginsFor: ['cam_ios', 'permission_handler_apple'],
      platform: 'ios',
      bad: ios('', camera),
      good: ios(
        '<key>NSCameraUsageDescription</key><string>Scan tickets at the gate</string>',
        camera,
      ),
      count: 1,
      contains: 'needed by cam_ios',
    );
    rule(
      'FPG-IOS-003',
      'useless usage descriptions',
      bad: ios(
        '<key>NSCameraUsageDescription</key><string></string>\n'
        '<key>NSContactsUsageDescription</key><string>TODO</string>\n'
        '<key>NSMotionUsageDescription</key><string>Count steps</string>',
      ),
      good: ios(
        '<key>NSCameraUsageDescription</key><string>Scan tickets at the gate</string>',
      ),
      count: 3,
    );
    String pbx(String id, {String target = '13.0'}) =>
        '''
\t\tA /* Release */ = {
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {
\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = $target;
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = $id;
\t\t\t};
\t\t\tname = Release;
\t\t};
''';
    _Files xcode(String text, [_Files more = const {}]) =>
        ios('', {'ios/Runner.xcodeproj/project.pbxproj': text, ...more});
    rule(
      'FPG-IOS-004',
      'a placeholder bundle ID',
      bad: xcode(pbx('com.example.demo')),
      good: xcode(pbx('app.demo') + pbx('com.example.demo.RunnerTests')),
    );
    rule(
      'FPG-IOS-005',
      'mismatched deployment targets',
      bad: xcode(pbx('a'), {'ios/Podfile': "platform :ios, '15.0'\n"}),
      good: xcode(pbx('a'), {'ios/Podfile': "platform :ios, '13.0'\n"}),
    );
    const defaults = {
      'ios/Runner/AppDelegate.swift': 'UserDefaults.standard.set(1)',
    };
    rule(
      'FPG-IOS-006',
      'undeclared required-reason APIs',
      bad: ios('', defaults),
      good: ios('', {
        ...defaults,
        'ios/Runner/PrivacyInfo.xcprivacy': plist(
          '<key>NSPrivacyAccessedAPITypes</key><array><dict>'
          '<key>NSPrivacyAccessedAPIType</key><string>NSPrivacyAccessedAPICategoryUserDefaults</string>'
          '</dict></array>',
        ),
      }),
    );
    rule(
      'FPG-IOS-007',
      'get-task-allow',
      bad: ios('', {
        'ios/Runner/Runner.entitlements': plist(
          '<key>get-task-allow</key><true/>',
        ),
      }),
      good: ios('', {'ios/Runner/Runner.entitlements': plist('')}),
    );
    rule(
      'FPG-IOS-008',
      'a fixed version',
      bad: ios('<key>CFBundleVersion</key><string>7</string>'),
      good: ios(
        r'<key>CFBundleVersion</key><string>$(FLUTTER_BUILD_NUMBER)</string>',
      ),
    );
    rule(
      'FPG-IOS-009',
      'undeclared encryption',
      bad: ios(''),
      good: ios('<key>ITSAppUsesNonExemptEncryption</key><false/>'),
      severity: Severity.info,
    );
    rule(
      'FPG-IOS-010',
      'file sharing',
      bad: ios('<key>UIFileSharingEnabled</key><true/>'),
      good: ios('<key>UIFileSharingEnabled</key><false/>'),
    );
    _Files mac(String body) => app({
      'macos/Runner/Release.entitlements': plist(body),
    }, deps: '  http: ^1.0.0\n');
    const sandbox = '<key>com.apple.security.app-sandbox</key><true/>';
    rule(
      'FPG-MAC-001',
      'no network entitlement',
      bad: mac(sandbox),
      good: mac('$sandbox<key>com.apple.security.network.client</key><true/>'),
    );
    rule(
      'FPG-MAC-002',
      'no sandbox',
      bad: mac(
        '<key>com.apple.security.cs.disable-library-validation</key><true/>',
      ),
      good: mac(sandbox),
      count: 2,
    );
    _Files info(String id) => app({
      'macos/Runner/Configs/AppInfo.xcconfig':
          'PRODUCT_BUNDLE_IDENTIFIER = $id.demo\n',
    });
    rule(
      'FPG-MAC-003',
      'placeholder app info',
      bad: info('com.example'),
      good: info('app.demo'),
    );
  });

  group('web and desktop', () {
    _Files web(String body) => app({'web/index.html': '<html>$body</html>'});
    rule(
      'FPG-WEB-001',
      'default metadata',
      bad: web('<meta name="description" content="A new Flutter project.">'),
      good: web('<meta name="description" content="Book a turf">'),
    );
    rule(
      'FPG-WEB-002',
      'unsafe scripts',
      bad: web(
        '<script src="http://cdn.shop.in/a.js"></script>'
        '<script src="https://cdn.shop.in/b.js"></script>',
      ),
      good: web(
        '<!-- <script src="http://cdn.shop.in/a.js"></script> -->'
        '<script src="flutter_bootstrap.js" async></script>'
        '<script src="https://maps.googleapis.com/maps/api/js"></script>'
        '<script src="https://cdn.shop.in/b.js" integrity="sha384-x"></script>',
      ),
      count: 2,
    );
    _Files windows(String company) => app({
      'windows/CMakeLists.txt': '',
      'windows/runner/Runner.rc': 'VALUE "CompanyName", "$company" "\\0"',
    });
    rule(
      'FPG-WIN-001',
      'placeholder file info',
      bad: windows('com.example'),
      good: windows('Demo Ltd'),
    );
    _Files linux(String id) =>
        app({'linux/CMakeLists.txt': 'set(APPLICATION_ID "$id")'});
    rule(
      'FPG-LIN-001',
      'a placeholder ID',
      bad: linux('com.example.demo'),
      good: linux('app.demo'),
    );
  });

  group('quality and release', () {
    rule(
      'FPG-QLT-001',
      'no lints',
      bad: app({}),
      good: app({
        'analysis_options.yaml': 'include: package:flutter_lints/flutter.yaml',
      }),
    );
    rule(
      'FPG-QLT-002',
      'open work',
      bad: main_('// TODO: a\n// FIXME: b\nvoid main() {}'),
      good: main_("void main() { show('TODO list'); }"),
      contains: '1 TODO and 1 FIXME',
    );
    rule(
      'FPG-QLT-003',
      'an oversized file',
      config: 'version: 1\ncode_quality:\n  max_file_lines: 3\n',
      bad: main_('void main() {\n\n\n\n}'),
      good: main_('void main() {}'),
    );
    rule(
      'FPG-QLT-004',
      'print()',
      bad: main_('void main() { print(1); print(2); }'),
      good: main_(
        "void main() { // print(1)\n x.print(2); debugPrint('print(3)'); }\nvoid print(o) {}",
      ),
      contains: '2 print() calls',
    );
    rule(
      'FPG-QLT-005',
      'a dead file',
      bad: app({
        'lib/main.dart': "import 'a.dart';\nvoid main() {}",
        'lib/a.dart': '',
        'lib/dead.dart': '',
      }),
      good: app({
        'lib/main.dart':
            "import 'a.dart'\n    if (dart.library.io) 'b.dart';\nimport 'package:demo/c.dart';\nvoid main() {}",
        'lib/a.dart': "part 'd.dart';",
        'lib/b.dart': '',
        'lib/c.dart': "export 'src/e.dart';",
        'lib/d.dart': "part of 'a.dart';",
        'lib/src/e.dart': '',
      }),
      count: 1,
    );
    rule(
      'FPG-TST-001',
      'no tests',
      bad: app({
        'test/widget_test.dart':
            "testWidgets('Counter increments smoke test', f);",
      }),
      good: app({'test/login_test.dart': 'void main() {}'}),
    );
    rule(
      'FPG-TST-002',
      'low coverage',
      config: 'version: 1\ncode_quality:\n  min_coverage: 80\n',
      bad: app({'coverage/lcov.info': 'DA:1,1\nDA:2,0\n'}),
      good: app({'coverage/lcov.info': 'DA:1,1\nDA:2,3\n'}),
      contains: '50.0%',
    );
    rule(
      'FPG-REL-001',
      'no build number',
      bad: app({
        'pubspec.yaml': minimalPubspec.replaceFirst('1.2.3+4', '1.2.3'),
      }),
      good: app({}),
    );
    rule(
      'FPG-REL-003',
      'an app that can be published',
      bad: app({
        'pubspec.yaml': minimalPubspec.replaceFirst('publish_to: none\n', ''),
      }),
      good: app({}),
    );
    rule(
      'FPG-REL-004',
      'a package name as label',
      bad: app({
        'pubspec.yaml': minimalPubspec.replaceFirst('demo', 'my_demo'),
        'android/app/src/main/AndroidManifest.xml': manifestPlain.replaceFirst(
          'Demo',
          'my_demo',
        ),
      }),
      good: app({}),
    );
  });

  test('FPG-CFG-002 reports a suppression only after its last day', () async {
    _proven.add('FPG-CFG-002');
    Future<CheckResult> on(DateTime day) => check(
      'FPG-CFG-002',
      app({}),
      now: day,
      config:
          'version: 1\nignore:\n  - rule: FPG-SEC-010\n    reason: Legacy printer\n    expires: 2026-12-30\n',
    );
    expect((await on(DateTime(2026, 12, 30, 23))).status, CheckStatus.passed);
    expect((await on(DateTime(2026, 12, 31))).status, CheckStatus.failed);
  });

  test('FPG-REL-002 recognises the template icon by content', () async {
    _proven.add('FPG-REL-002');
    // The hash set is what matters; the icon itself is Google's artwork and
    // is not copied into this repository.
    final own = await check('FPG-REL-002', {
      ...androidApp,
      'android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png': 'mine',
    });
    expect(own.status, CheckStatus.passed);
    final sdk = Platform.environment['FLUTTER_ROOT'];
    if (sdk == null) return markTestSkipped('Needs FLUTTER_ROOT');
    final dir = writeFiles(androidApp);
    const icon = 'android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png';
    File('${dir.path}/$icon').parent.createSync(recursive: true);
    File(
      '$sdk/packages/flutter_tools/templates/app/android.tmpl/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png',
    ).copySync('${dir.path}/$icon');
    final result = await AuditEngine(builtInRules).run(
      AuditContext(
        project: await Project.load(dir.path),
        config: const GuardConfig(),
        now: testNow,
      ),
      selection: const RuleSelection(ids: {'FPG-REL-002'}),
    );
    expect(result.active.single.severity, Severity.high);
  });

  test('sensitive identifiers', () {
    for (final yes in ['token', 'accessToken', 'user_password', 'apiKey']) {
      expect(isSensitiveIdentifier(yes), isTrue, reason: yes);
    }
    for (final no in ['tokenCount', 'passwordField', 'kApiToken', 'author']) {
      expect(isSensitiveIdentifier(no), isFalse, reason: no);
    }
  });

  test('every rule is documented and proven by a test', () {
    final ids = [for (final r in builtInRules) r.info.id];
    expect(ids.toSet(), hasLength(ids.length), reason: 'IDs are unique');
    for (final r in builtInRules) {
      final i = r.info;
      expect(i.id, matches(r'^FPG-[A-Z]{3}-\d{3}$'));
      expect(i.why.length, greaterThan(20), reason: i.id);
      expect(i.fix, isNotEmpty, reason: i.id);
      if (i.confidence == Confidence.medium) {
        expect(i.falsePositives.isNotEmpty || i.references.isNotEmpty, isTrue);
      }
      for (final url in i.references) {
        expect(url, startsWith('https://'), reason: i.id);
      }
    }
    // The two rules that run the Dart SDK are covered by integration tests.
    const integration = {'FPG-QLT-010', 'FPG-QLT-011'};
    expect(
      ids.toSet().difference(_proven).difference(integration),
      {'FPG-REL-002'}.difference(_proven),
    );
  });
}
