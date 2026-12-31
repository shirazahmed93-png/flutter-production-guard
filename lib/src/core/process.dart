/// Safe process helpers.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

/// Finds [name] on `PATH` and returns an absolute path.
///
/// Relative `PATH` entries and anything inside [untrusted] are ignored, so a
/// program planted in the audited project can never be started. (On Windows
/// the system would otherwise look in the current directory first.)
String? findExecutable(String name, {required String untrusted}) {
  final env = Platform.environment;
  final path =
      env['PATH'] ??
      env.entries
          .where((e) => e.key.toUpperCase() == 'PATH')
          .map((e) => e.value)
          .firstOrNull ??
      '';
  final names = Platform.isWindows
      ? ['$name.exe', '$name.bat', '$name.cmd']
      : [name];
  final root = p.canonicalize(untrusted);
  for (final dir in path.split(Platform.isWindows ? ';' : ':')) {
    if (dir.isEmpty || !p.isAbsolute(dir)) continue;
    final canonical = p.canonicalize(dir);
    if (canonical == root || p.isWithin(root, canonical)) continue;
    for (final n in names) {
      final file = File(p.join(dir, n));
      if (file.existsSync()) return file.path;
    }
  }
  return null;
}

/// Output of a finished process.
class ToolOutput {
  /// Creates an output record.
  const ToolOutput(this.exitCode, this.stdout, this.stderr);

  /// Exit code.
  final int exitCode;

  /// Standard output.
  final String stdout;

  /// Standard error.
  final String stderr;
}

/// Runs [executable] and returns its output, or null when it cannot start or
/// exceeds [timeout].
Future<ToolOutput?> runTool(
  String executable,
  List<String> arguments, {
  required String workingDirectory,
  Map<String, String>? environment,
  Duration timeout = const Duration(minutes: 5),
}) async {
  final Process process;
  try {
    process = await Process.start(
      executable,
      arguments,
      workingDirectory: workingDirectory,
      environment: environment,
      // Batch files (flutter.bat, dart.bat) need the shell on Windows.
      runInShell: Platform.isWindows && !executable.endsWith('.exe'),
    );
  } on ProcessException {
    return null;
  }
  const decoder = Utf8Decoder(allowMalformed: true);
  final out = process.stdout.transform(decoder).join();
  final err = process.stderr.transform(decoder).join();
  try {
    await process.stdin.close();
  } on Object {
    // The process may already have closed its end.
  }
  var timedOut = false;
  final code = await process.exitCode.timeout(
    timeout,
    onTimeout: () {
      timedOut = true;
      process.kill(ProcessSignal.sigkill);
      return -1;
    },
  );
  if (timedOut) return null;
  return ToolOutput(code, await out, await err);
}
