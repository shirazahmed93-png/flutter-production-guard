/// Terminal output.
library;

import 'dart:io';

import '../core/engine.dart';
import '../core/model.dart';
import 'json_report.dart' show disclaimer;

/// Colours and symbols for a terminal. Meaning is never carried by colour
/// alone: every status also has a word.
class TerminalStyle {
  /// Creates a style.
  const TerminalStyle({
    required this.color,
    required this.unicode,
    this.width = 80,
  });

  /// Detects what [out] supports. Honours `NO_COLOR` and `FORCE_COLOR`.
  factory TerminalStyle.detect(Stdout out, {bool? color}) {
    final env = Platform.environment;
    final wanted =
        color ??
        ((env['NO_COLOR'] ?? '').isEmpty &&
            ((env['FORCE_COLOR'] ?? '').isNotEmpty ||
                (out.hasTerminal && out.supportsAnsiEscapes)));
    final unicode =
        !Platform.isWindows ||
        env.containsKey('WT_SESSION') ||
        env['TERM_PROGRAM'] == 'vscode';
    return TerminalStyle(
      color: wanted,
      unicode: unicode,
      width: out.hasTerminal ? out.terminalColumns.clamp(50, 110) : 100,
    );
  }

  /// Whether to use ANSI colours.
  final bool color;

  /// Whether to use characters outside ASCII.
  final bool unicode;

  /// Line width.
  final int width;

  String _wrap(String code, String s) => color ? '\x1B[${code}m$s\x1B[0m' : s;

  /// Bold text.
  String bold(String s) => _wrap('1', s);

  /// De-emphasised text.
  String dim(String s) => _wrap('2', s);

  /// Accent colour.
  String accent(String s) => _wrap('94', s);

  /// Success colour.
  String good(String s) => _wrap('32', s);

  /// Colour for [severity].
  String severity(Severity severity, String s) => _wrap(switch (severity) {
    Severity.critical => '1;37;41',
    Severity.high => '1;31',
    Severity.medium => '33',
    Severity.low => '36',
    Severity.info => '2',
  }, s);

  /// Colour for a [score].
  String score(int score, String s) => _wrap(
    score >= 85
        ? '32'
        : score >= 70
        ? '33'
        : '31',
    s,
  );

  /// A bar of [value] percent.
  String bar(int value, {int length = 20}) {
    final full = (value * length / 100).round();
    return unicode
        ? '${'█' * full}${dim('░' * (length - full))}'
        : '${'#' * full}${dim('-' * (length - full))}';
  }

  /// Wraps [text] to the terminal width with [indent].
  String wrap(String text, String indent) {
    final lines = <String>[];
    var line = '';
    for (final word in text.split(RegExp(r'\s+'))) {
      if (line.isNotEmpty &&
          indent.length + line.length + word.length + 1 > width) {
        lines.add(line);
        line = '';
      }
      line = line.isEmpty ? word : '$line $word';
    }
    lines.add(line);
    return lines.map((l) => '$indent$l').join('\n');
  }
}

/// Renders [r].
String terminalReport(
  AuditResult r,
  TerminalStyle s, {
  bool quiet = false,
  bool verbose = false,
  int perRule = 5,
}) {
  final b = StringBuffer();
  final score = r.score.overall;
  final counts = [
    for (final severity in Severity.values)
      if (r.counts[severity]! > 0)
        s.severity(severity, '${r.counts[severity]} ${severity.name}'),
  ];
  final summary =
      '${score == null ? 'No score' : 'Score ${s.score(score, s.bold('$score/100'))}'}'
      '${r.partial ? ' (partial)' : ''}: '
      '${counts.isEmpty ? s.good('no findings') : counts.join(', ')}';
  if (quiet) return '${r.projectName}: $summary\n';

  b
    ..writeln()
    ..writeln(
      '${s.bold(s.accent('Flutter Production Guard'))} ${s.dim(r.toolVersion)}',
    )
    ..writeln(
      '${r.projectName}${r.projectVersion == null ? '' : ' ${r.projectVersion}'}'
      '${r.platforms.isEmpty ? '' : s.dim(' (${r.platforms.map((p) => p.label).join(', ')})')}'
      '${r.offline ? s.dim(', offline') : ''}',
    )
    ..writeln();

  // Group repeats so that one noisy rule cannot bury the rest.
  final groups = <(String, Severity), List<Finding>>{};
  for (final f in r.active) {
    groups.putIfAbsent((f.rule.id, f.severity), () => []).add(f);
  }
  for (final group in groups.values) {
    final first = group.first;
    final tag = first.severity.name.toUpperCase();
    b.writeln(
      '${s.severity(first.severity, ' $tag ')} ${s.bold(first.rule.title)} '
      '${s.dim(first.rule.id)}'
      '${first.confidence == Confidence.high ? '' : s.dim(' (heuristic, ${first.confidence.name} confidence)')}',
    );
    final shown = verbose ? group : group.take(perRule);
    // One message for many places is printed once.
    final same = group.every((f) => f.message == first.message);
    if (same) b.writeln(s.wrap(first.message, '    '));
    for (final f in shown) {
      if (!same) b.writeln(s.wrap(f.message, '    '));
      if (f.path != null) b.writeln('    ${s.accent(f.location)}');
    }
    if (group.length > shown.length) {
      b.writeln(
        s.dim('    and ${group.length - shown.length} more (use --verbose)'),
      );
    }
    b
      ..writeln(s.wrap('Fix: ${first.fix}', '    '))
      ..writeln();
  }

  final manual = r.withStatus(CheckStatus.manual);
  if (manual.isNotEmpty || r.manualChecks.isNotEmpty) {
    b.writeln(s.bold('Not verified: needs a person'));
    for (final c in manual) {
      b.writeln(s.wrap('- ${c.rule.title}: ${c.note}', '  '));
    }
    for (final m in r.manualChecks) {
      b.writeln(s.wrap('- ${m.title}', '  '));
      if (verbose) b.writeln(s.dim(s.wrap(m.detail, '    ')));
    }
    b.writeln();
  }

  final errors = r.withStatus(CheckStatus.error);
  if (errors.isNotEmpty) {
    b.writeln(s.bold('Checks that failed to run'));
    for (final c in errors) {
      b.writeln(s.wrap('- ${c.rule.id}: ${c.note}', '  '));
    }
    b.writeln();
  }
  if (verbose) {
    for (final (title, status) in const [
      ('Passed', CheckStatus.passed),
      ('Skipped', CheckStatus.skipped),
      ('Not applicable', CheckStatus.notApplicable),
    ]) {
      final list = r.withStatus(status);
      if (list.isEmpty) continue;
      b.writeln(s.bold('$title (${list.length})'));
      for (final c in list) {
        b.writeln(
          '  ${c.rule.id} ${c.rule.title}${c.note == null ? '' : s.dim(': ${c.note}')}',
        );
      }
      b.writeln();
    }
    final suppressed = r.findings.where((f) => !f.active).toList();
    if (suppressed.isNotEmpty) {
      b.writeln(s.bold('Suppressed (${suppressed.length})'));
      for (final f in suppressed) {
        b.writeln(
          '  ${f.rule.id} ${f.location}: ${f.suppression!.reason}'
          '${f.suppression!.expires == null ? '' : ' (until ${f.suppression!.expires!.toIso8601String().substring(0, 10)})'}',
        );
      }
      b.writeln();
    }
  }

  b.writeln(s.bold('Readiness'));
  for (final c in r.score.categories) {
    final value = c.score;
    b.writeln(
      '  ${c.category.label.padRight(19)}'
      '${value == null ? s.dim('not assessed') : '${s.score(value, s.bar(value))} ${'$value'.padLeft(3)}'}',
    );
  }
  final suppressed = r.findings.length - r.active.length;
  b
    ..writeln()
    ..writeln(summary);
  if (r.score.cap != null) {
    b.writeln(
      s.dim(
        'The score stays low while a ${r.score.cap!.name} finding is open.',
      ),
    );
  }
  b.writeln(
    '${r.withStatus(CheckStatus.passed).length} checks passed, '
    '${r.withStatus(CheckStatus.failed).length} with findings, '
    '${r.withStatus(CheckStatus.skipped).length} skipped, '
    '${manual.length + r.manualChecks.length} for a person'
    '${suppressed == 0 ? '' : ', $suppressed findings suppressed'} '
    '${s.dim('in ${(r.elapsed.inMilliseconds / 1000).toStringAsFixed(1)} s')}',
  );
  for (final note in r.notes) {
    b.writeln(s.wrap('Note: $note', ''));
  }
  b.writeln(s.dim(s.wrap(disclaimer, '')));
  return b.toString();
}
