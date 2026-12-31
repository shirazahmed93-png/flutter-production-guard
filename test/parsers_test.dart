import 'dart:convert';
import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';
import 'package:flutter_production_guard/src/dependencies/pub_api.dart';
import 'package:flutter_production_guard/src/parsers/firebase_rules.dart';
import 'package:flutter_production_guard/src/parsers/gradle.dart';
import 'package:flutter_production_guard/src/parsers/plist.dart';
import 'package:pub_semver/pub_semver.dart';
import 'package:test/test.dart';

import 'support.dart';

void main() {
  group('Dart lexer', () {
    test('keeps offsets and separates code, strings and comments', () {
      const text =
          "a('x // y'); // b('z')\n/* /* n */ c */ d(r'\\', '''e\n''');";
      final s = DartSource(text);
      expect(s.code.length, text.length);
      expect(s.comments.length, text.length);
      expect(s.strings.map((e) => e.text), ['x // y', r'\', 'e\n']);
      expect(s.code, isNot(contains('b(')));
      expect(s.code, isNot(contains('c')));
      expect(s.code, contains('d('));
      expect(s.comments, contains("b('z')"));
      expect(s.lineAt(text.indexOf('d(')), 2);
    });

    test('keeps interpolated code, including nested strings', () {
      final s = DartSource(r"""f('a $b ${c['k${d}']} e');""");
      for (final kept in ['b', 'c', 'd']) {
        expect(s.code, contains(kept));
      }
      expect(s.code, isNot(contains('e')));
      expect(s.closing(1), s.code.length - 1);
    });

    test('recovers from unterminated input', () {
      for (final bad in ["'abc\nx", '/* a', "'''", r"'$", r"'${", r"'\"]) {
        expect(DartSource(bad).code.length, bad.length);
      }
    });
  });

  group('Gradle', () {
    test('reads Kotlin and Groovy values', () {
      final kotlin = parseGradle('''
android {
  buildTypes { getByName("release") { isMinifyEnabled = true; x = "a}b" } }
  defaultConfig { applicationId = "a.b" // note
  targetSdk = 36 }
}''');
      final release = kotlin.find(['android', 'buildTypes', 'release']).single;
      expect(release.value(['isMinifyEnabled'])!.asBool, isTrue);
      expect(release.value(['x'])!.asString, 'a}b');
      final config = kotlin.find(['android', 'defaultConfig']).single;
      expect(config.value(['targetSdk'])!.asInt, 36);
      expect(config.value(['targetSdk'])!.line, 4);

      final groovy = parseGradle(
        "android {\n defaultConfig {\n  targetSdkVersion(35)\n  applicationId 'a.b'\n }\n}",
      ).find(['android', 'defaultConfig']).single;
      expect(groovy.value(['targetSdkVersion'])!.asInt, 35);
      expect(groovy.value(['applicationId'])!.asString, 'a.b');
    });

    test('an expression is not mistaken for a literal', () {
      final b = parseGradle(
        r'a = "x${y}"'
        '\nb = foo("1")\nc = 1 + 2',
      );
      expect(b.value(['a'])!.asString, isNull);
      expect(b.value(['b'])!.asString, isNull);
      expect(b.value(['c'])!.asInt, isNull);
    });

    test('hostile nesting is bounded', () {
      expect(parseGradle('a {' * 50000).children, hasLength(1));
    });
  });

  test('property lists', () {
    final p = Plist.parse(
      plist(
        '<key>A</key><dict><key>B</key><array><true/><integer>3</integer></array></dict>',
      ),
    );
    expect(p['A'], {
      'B': [true, 3],
    });
    expect(p.line('A'), 5);
    for (final bad in ['bplist00x', '<plist><array/></plist>', '<a', '']) {
      expect(() => Plist.parse(bad), throwsFormatException);
    }
  });

  test('Firebase rules resolve helper functions and paths', () {
    final rules = parseFirebaseRules('''
service cloud.firestore { match /databases/{database}/documents {
  function signedIn() { return request.auth != null; }
  match /a/{id} {
    allow get, list: if signedIn() && resource.data.open;
    match /b/{x} { allow write: if (signedIn()); }
  }
  match /{document=**} { allow read; }
} }''');
    expect(rules, hasLength(3));
    expect(rules[0].operations, {'get', 'list'});
    expect(rules[0].isAnySignedIn, isFalse);
    expect(rules[1].path, '/databases/{database}/documents/a/{id}/b/{x}');
    expect(rules[1].isAnySignedIn, isTrue);
    expect(rules[2].coversEverything && rules[2].isPublic, isTrue);
  });

  group('pub.dev client', () {
    test('CVSS v3 base scores match the published examples', () {
      // Vectors and scores from the FIRST.org CVSS v3.1 examples and NVD.
      for (final (vector, score) in [
        ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8),
        ('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 7.5),
        ('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1),
        ('CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', 7.8),
        ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0),
        ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0.0),
      ]) {
        expect(cvss3BaseScore(vector), score, reason: vector);
      }
      expect(cvss3BaseScore('CVSS:4.0/AV:N'), isNull);
      expect(cvss3BaseScore('CVSS:3.1/AV:N'), isNull);
    });

    test('advisory ranges follow the OSV rules', () {
      Advisory of(List<Map<String, Object?>> events) => Advisory.fromOsv({
        'id': 'X',
        'affected': [
          {
            'package': {'name': 'a'},
            'ranges': [
              {'events': events},
            ],
          },
          {
            'package': {'name': 'other'},
            'versions': ['9.9.9'],
          },
        ],
      }, 'a');
      bool hit(Advisory a, String v) => a.affects(Version.parse(v));
      final fixed = of([
        {'introduced': '1.0.0'},
        {'fixed': '1.2.0'},
        {'introduced': '2.0.0'},
        {'fixed': '2.1.0'},
      ]);
      expect(
        [
          '0.9.0',
          '1.0.0',
          '1.1.9',
          '1.2.0',
          '2.0.5',
          '2.1.0',
        ].map((v) => hit(fixed, v)),
        [false, true, true, false, true, false],
      );
      expect(hit(fixed, '9.9.9'), isFalse);
      final last = of([
        {'introduced': '0'},
        {'last_affected': '1.5.0'},
      ]);
      expect(hit(last, '1.5.0') && !hit(last, '1.5.1'), isTrue);
      expect(
        hit(
          of([
            {'introduced': '0'},
          ]),
          '99.0.0',
        ),
        isTrue,
      );
    });

    test('talks HTTP, retries, and limits parallel requests', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      var open = 0, most = 0, flaky = 0;
      server.listen((request) async {
        open++;
        if (open > most) most = open;
        await Future<void>.delayed(const Duration(milliseconds: 20));
        open--;
        final name = request.uri.pathSegments[2];
        final response = request.response;
        if (name == 'gone') {
          response.statusCode = 404;
        } else if (name == 'down') {
          response.statusCode = 503;
        } else if (name == 'junk') {
          response.write('<html>');
        } else if (name == 'flaky' && flaky++ == 0) {
          final socket = await response.detachSocket(writeHeaders: false);
          socket.destroy();
          return;
        } else if (request.uri.path.endsWith('/advisories')) {
          response.write(
            jsonEncode({
              'advisories': [
                {'id': 'A', 'affected': <Object?>[]},
                {'id': 'W', 'withdrawn': '2024-01-01'},
              ],
            }),
          );
        } else {
          response.write(
            jsonEncode({
              'latest': {'version': '2.0.0'},
              'isDiscontinued': true,
              'advisoriesUpdated': '2026-01-01',
              'versions': [
                {'version': '1.0.0', 'retracted': true},
              ],
            }),
          );
        }
        await response.close();
      });
      final api = HttpPubApi(
        base: Uri.parse('http://127.0.0.1:${server.port}'),
      );
      addTearDown(api.close);
      final all = await Future.wait([
        for (var i = 0; i < 40; i++) api.metadata('p$i'),
      ]);
      expect(all.every((m) => m!.latest == Version(2, 0, 0)), isTrue);
      expect(all.first!.retracted, {'1.0.0'});
      expect(most, inInclusiveRange(2, 8));
      expect(await api.metadata('gone'), isNull);
      expect((await api.metadata('flaky'))!.discontinued, isTrue);
      expect((await api.advisories('p1')).map((a) => a.id), ['A']);
      for (final bad in ['down', 'junk', '../../evil', 'a/b?c']) {
        await expectLater(
          api.metadata(bad),
          throwsA(isA<PubApiException>()),
          reason: bad,
        );
      }
    });
  });
}
