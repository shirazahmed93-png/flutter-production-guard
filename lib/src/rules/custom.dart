/// Runs the pattern rules a project declares in its configuration.
library;

import 'dart:async';
import 'dart:isolate';

import 'package:glob/glob.dart';
import 'package:path/path.dart' as p;

import '../configuration/config.dart';
import '../core/model.dart';
import '../core/redact.dart';
import '../core/rule.dart';

/// Turns [custom] into a rule.
///
/// The pattern comes from the audited project, so it is untrusted: a crafted
/// expression could run forever. It is matched in a separate isolate that is
/// stopped after [timeout].
Rule customRule(
  CustomRule custom, {
  Duration timeout = const Duration(seconds: 10),
}) => Rule(
  RuleInfo(
    id: custom.id,
    title: Redactor.clean(custom.title),
    module: AuditModule.custom,
    category: AuditCategory.codeQuality,
    severity: custom.severity,
    confidence: Confidence.medium,
    why: 'A rule this project defined in flutter_guard.yaml.',
    fix: Redactor.clean(custom.fix),
  ),
  (context, report) async {
    final glob = Glob(custom.files, context: p.posix, recursive: true);
    final texts = <String, String>{
      for (final f in context.project.textFiles)
        if (glob.matches(f)) f: ?context.project.read(f),
    };
    final matches = await _search(custom.pattern, texts, timeout);
    if (matches == null) {
      return report.skip(
        'The pattern took longer than ${timeout.inSeconds} seconds',
      );
    }
    for (final (path, line) in matches) {
      report.add(custom.message, path: path, line: line, key: custom.id);
    }
  },
);

Future<List<(String, int)>?> _search(
  String pattern,
  Map<String, String> texts,
  Duration timeout,
) async {
  final port = ReceivePort();
  final isolate = await Isolate.spawn(_worker, (
    port.sendPort,
    pattern,
    texts,
  ), onExit: port.sendPort);
  try {
    final result = await port.first.timeout(timeout, onTimeout: () => null);
    return result is List<(String, int)> ? result : null;
  } finally {
    isolate.kill(priority: Isolate.immediate);
    port.close();
  }
}

void _worker((SendPort, String, Map<String, String>) message) {
  final (port, pattern, texts) = message;
  final re = RegExp(pattern, multiLine: true);
  final out = <(String, int)>[];
  texts.forEach((path, text) {
    for (final m in re.allMatches(text)) {
      if (out.length >= 500) return;
      out.add((path, '\n'.allMatches(text.substring(0, m.start)).length + 1));
    }
  });
  Isolate.exit(port, out);
}
