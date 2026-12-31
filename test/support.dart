/// Helpers that build throw-away projects.
///
/// Credentials in tests are assembled at run time, so this repository never
/// contains a string that looks like a live secret.
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';
import 'package:flutter_production_guard/src/core/baseline.dart';
import 'package:flutter_production_guard/src/dependencies/pub_api.dart';
import 'package:path/path.dart' as p;
import 'package:pub_semver/pub_semver.dart';
import 'package:test/test.dart';

/// The date tests pretend it is.
final testNow = DateTime.utc(2026, 12, 31);

/// Synthetic credentials. None of them has ever been valid.
abstract final class Fake {
  static const _body = 'Q7fK2mZ9xR4tV8bN3cL6wP5sD1gH0jYaEuTiOoXqWkSd';

  static final aws = 'AK${'IA'}Q7ZK2MZ7XR4TV6BN';
  static final github = 'gh${'p_'}${_body.substring(0, 36)}';
  static final stripe = 'sk_${'live_'}${_body.substring(0, 24)}';
  static final slack = 'xo${'xb-'}2481632-${_body.substring(0, 20)}';
  static final google = 'AI${'za'}Sy${_body.substring(0, 33)}';
  static final generic = _body.substring(0, 32);
  static final jwt =
      'ey${'Jh'}bGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.${_body.substring(0, 20)}';
  static final pem =
      '-----BEGIN ${'PRIVATE'} KEY-----\n'
      '${'MIIEvQ' * 12}\n'
      '-----END ${'PRIVATE'} KEY-----\n';

  static List<String> get all => [
    aws,
    github,
    stripe,
    slack,
    google,
    generic,
    jwt,
  ];
}

const minimalPubspec = '''
name: demo
publish_to: none
version: 1.2.3+4
environment:
  sdk: ^3.8.0
dependencies:
  flutter:
    sdk: flutter
''';

/// Marks a map of files as a Flutter app with an Android runner.
const androidApp = {
  'pubspec.yaml': minimalPubspec,
  'lib/main.dart': 'void main() {}\n',
  'android/app/src/main/AndroidManifest.xml': manifestPlain,
  'android/app/build.gradle.kts': gradlePlain,
};

const manifestPlain = '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:label="Demo" android:allowBackup="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
''';

const gradlePlain = '''
android {
    namespace = "app.demo"
    defaultConfig {
        applicationId = "app.demo"
        minSdk = 24
        targetSdk = 36
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }
    buildTypes {
        release { signingConfig = signingConfigs.getByName("release") }
    }
}
''';

/// Wraps [body] in a property list.
String plist(String body) =>
    '''
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
$body
</dict>
</plist>
''';

/// Writes [files] into a temporary directory that is removed after the test.
Directory writeFiles(Map<String, String> files) {
  final dir = Directory.systemTemp.createTempSync('fpg_');
  addTearDown(() {
    if (dir.existsSync()) dir.deleteSync(recursive: true);
  });
  files.forEach((path, content) {
    File(p.joinAll([dir.path, ...path.split('/')]))
      ..parent.createSync(recursive: true)
      ..writeAsStringSync(content);
  });
  return dir;
}

/// Turns [dir] into a git repository and commits everything not ignored.
void commit(Directory dir) {
  for (final args in [
    ['init', '-q'],
    ['add', '-A'],
    [
      '-c', 'user.name=t', '-c', 'user.email=t@example.com', //
      '-c', 'commit.gpgsign=false', 'commit', '-q', '-m', 'x',
    ],
  ]) {
    final r = Process.runSync('git', args, workingDirectory: dir.path);
    if (r.exitCode != 0) fail('git ${args.first}: ${r.stderr}');
  }
}

/// Files that make [plugins] (name to its own files) resolvable.
Map<String, String> resolved(
  Map<String, Map<String, String>> plugins, {
  String platform = 'android',
}) => {
  '.dart_tool/package_config.json': jsonEncode({
    'configVersion': 2,
    'packages': [
      for (final name in plugins.keys)
        {'name': name, 'rootUri': '../.cache/$name', 'packageUri': 'lib/'},
      {'name': 'demo', 'rootUri': '../', 'packageUri': 'lib/'},
    ],
  }),
  for (final e in plugins.entries)
    for (final f in e.value.entries) '.cache/${e.key}/${f.key}': f.value,
};

/// Audits [files] with a single rule and returns its outcome.
Future<CheckResult> check(
  String rule,
  Map<String, String> files, {
  bool git = false,
  DateTime? now,
  PubApi? pub,
  String? config,
  List<String> pluginsFor = const [],
  String platform = 'android',
  Baseline? baseline,
}) async {
  final dir = writeFiles(files);
  if (pluginsFor.isNotEmpty) {
    // Plugin paths are absolute, as Flutter writes them.
    File(p.join(dir.path, '.flutter-plugins-dependencies')).writeAsStringSync(
      jsonEncode({
        'plugins': {
          platform: [
            for (final name in pluginsFor)
              {
                'name': name,
                'path': p.join(dir.path, '.cache', name),
                'dev_dependency': false,
              },
          ],
        },
      }),
    );
  }
  if (git) commit(dir);
  final guard = config == null
      ? const GuardConfig()
      : GuardConfig.parse(config);
  final result = await AuditEngine(builtInRules).run(
    AuditContext(
      project: await Project.load(dir.path, exclude: guard.exclude),
      config: guard,
      now: now ?? testNow,
      pub: pub,
    ),
    selection: RuleSelection(ids: {rule}),
    baseline: baseline,
  );
  return result.checks.single;
}

/// Runs the CLI against captured output.
Future<({int code, String out, String err})> cli(
  List<String> args, {
  PubApi Function()? pub,
  DateTime? now,
  List<Rule> extraRules = const [],
}) async {
  final out = StringBuffer(), err = StringBuffer();
  final code = await runFlutterGuard(
    args,
    environment: CliEnvironment(
      out: out,
      err: err,
      now: () => now ?? testNow,
      pub: pub ?? () => FakePub({}),
      extraRules: extraRules,
    ),
  );
  return (code: code, out: '$out', err: '$err');
}

/// A pub.dev that never touches the network.
class FakePub implements PubApi {
  FakePub(this.packages, {this.advisoryJson = const {}, this.fail = false});

  final Map<String, PackageMetadata> packages;
  final Map<String, List<Map<String, Object?>>> advisoryJson;
  final bool fail;
  final asked = <String>[];

  static PackageMetadata package(
    String name,
    String latest, {
    bool discontinued = false,
    String? replacedBy,
    Set<String> retracted = const {},
    bool advisories = false,
  }) => PackageMetadata(
    name: name,
    latest: Version.parse(latest),
    discontinued: discontinued,
    replacedBy: replacedBy,
    retracted: retracted,
    hasAdvisories: advisories,
  );

  @override
  Future<PackageMetadata?> metadata(String name) async {
    asked.add(name);
    if (fail) throw const PubApiException('pub.dev could not be reached');
    return packages[name];
  }

  @override
  Future<List<Advisory>> advisories(String name) async => [
    for (final json in advisoryJson[name] ?? const <Map<String, Object?>>[])
      Advisory.fromOsv(json, name),
  ];

  @override
  void close() {}
}

/// A lockfile with [packages] as name to (version, dependency kind).
String lockfile(
  Map<String, (String, String)> packages, {
  String url = 'https://pub.dev',
}) => [
  'packages:',
  for (final e in packages.entries) ...[
    '  ${e.key}:',
    '    dependency: "${e.value.$2}"',
    '    description:',
    '      name: ${e.key}',
    '      url: "$url"',
    '    source: hosted',
    '    version: "${e.value.$1}"',
  ],
  'sdks:',
  '  dart: ">=3.8.0 <4.0.0"',
  '',
].join('\n');
