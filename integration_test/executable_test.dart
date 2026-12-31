/// Runs the real executable as a separate process.
library;

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import '../test/fixtures.dart';

void main() {
  final script = p.absolute('bin', 'flutter_guard.dart');

  Future<ProcessResult> run(List<String> args, {String? from}) => Process.run(
    Platform.resolvedExecutable,
    [
      '--packages=${p.absolute('.dart_tool', 'package_config.json')}',
      script,
      ...args,
    ],
    workingDirectory: from,
    stdoutEncoding: utf8,
    stderrEncoding: utf8,
    environment: {'CI': 'true'},
  );

  test('audits the current directory and sets the exit code', () async {
    final bad = fixture('vulnerable_app');
    final r = await run(['audit', '--offline'], from: bad.path);
    expect(r.exitCode, 1, reason: '${r.stderr}');
    expect(r.stdout, contains('CRITICAL'));
    final clean = fixture('clean_app');
    final ok = await run(['audit', '--offline', '-q'], from: clean.path);
    expect(ok.exitCode, 0, reason: '${ok.stdout}');
  });

  test('writes large reports completely before it exits', () async {
    final bad = fixture('vulnerable_app');
    final r = await run([
      'report', '-f', 'json', '-o', '-', '--offline', '-p', bad.path, //
    ]);
    expect(jsonDecode(r.stdout as String), isA<Map<String, Object?>>());
  });

  test('--run-tools includes the Dart analyzer and formatter', () async {
    final clean = fixture('clean_app');
    File(p.join(clean.path, 'analysis_options.yaml')).writeAsStringSync('');
    File(p.join(clean.path, 'lib', 'main.dart')).writeAsStringSync(
      "import 'list_page.dart';\nvoid main( ){ showList();int x='a'; }\n",
    );
    final r = await run([
      'audit', '--offline', '--run-tools', '-f', 'json', '-p', clean.path, //
      '--rule', 'FPG-QLT-010', '--rule', 'FPG-QLT-011',
    ]);
    final json = jsonDecode(r.stdout as String) as Map<String, Object?>;
    final findings = (json['findings'] as List).cast<Map<String, Object?>>();
    expect(findings.map((f) => f['ruleId']).toSet(), {
      'FPG-QLT-010',
      'FPG-QLT-011',
    }, reason: '${json['checks']}');
    final error = findings.firstWhere((f) => f['severity'] == 'high');
    expect(error['path'], 'lib/main.dart');
    expect(error['line'], 2);
  }, timeout: const Timeout(Duration(minutes: 3)));

  test(
    '--run-tools reports project paths through a linked folder',
    () async {
      final clean = fixture('clean_app');
      File(p.join(clean.path, 'analysis_options.yaml')).writeAsStringSync('');
      File(
        p.join(clean.path, 'lib', 'main.dart'),
      ).writeAsStringSync("void main() { int x = 'a'; }\n");
      final link = Link('${clean.path}_link')..createSync(clean.path);
      addTearDown(link.deleteSync);
      final r = await run([
        'audit', '--offline', '--run-tools', '-f', 'json', '-p', link.path, //
        '--rule', 'FPG-QLT-010',
      ]);
      final json = jsonDecode(r.stdout as String) as Map<String, Object?>;
      final findings = (json['findings'] as List).cast<Map<String, Object?>>();
      expect(findings.first['path'], 'lib/main.dart');
    },
    testOn: '!windows',
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'looks up a real package on pub.dev',
    () async {
      // Needs the internet, so it only runs when asked to.
      final bad = fixture('vulnerable_app');
      final r = await run([
        'audit', '--rule', 'FPG-DEP-020', '-f', 'json', '-p', bad.path, //
      ]);
      expect(r.stdout, contains('GHSA-4rgh-jx4f-qfcq'));
    },
    skip: Platform.environment['FPG_ONLINE_TESTS'] == '1'
        ? false
        : 'Set FPG_ONLINE_TESTS=1',
  );
}
