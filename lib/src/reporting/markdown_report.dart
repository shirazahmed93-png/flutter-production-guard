/// Markdown summary, sized for pull request comments and job summaries.
library;

import '../core/engine.dart';
import '../core/model.dart';
import 'json_report.dart' show disclaimer;

/// Escapes [text] for use in a Markdown table cell.
String escapeMarkdown(String text) => text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAllMapped(RegExp(r'[\\`*_\[\]|#!~@]'), (m) => '\\${m[0]}')
    .replaceAll('\n', ' ');

/// Builds the summary. At most [limit] findings are listed.
String markdownReport(AuditResult r, {int limit = 50}) {
  final b = StringBuffer()
    ..writeln('# Flutter Production Guard: ${escapeMarkdown(r.projectName)}')
    ..writeln()
    ..writeln(
      r.score.overall == null
          ? '**No score**: nothing could be assessed.'
          : '**Score ${r.score.overall} / 100**'
                '${r.partial ? ' (partial audit)' : ''}'
                '${r.score.cap == null ? '' : ', held down by an open ${r.score.cap!.name} finding'}',
    )
    ..writeln()
    ..writeln('| Critical | High | Medium | Low | Info |')
    ..writeln('| ---: | ---: | ---: | ---: | ---: |')
    ..writeln('| ${Severity.values.map((s) => r.counts[s]).join(' | ')} |')
    ..writeln()
    ..writeln('| Category | Score | Checks run | Findings |')
    ..writeln('| --- | ---: | ---: | ---: |');
  for (final c in r.score.categories) {
    b.writeln(
      '| ${c.category.label} | ${c.score ?? 'not assessed'} | ${c.checks} | ${c.findings} |',
    );
  }
  if (r.active.isNotEmpty) {
    b
      ..writeln()
      ..writeln('## Findings')
      ..writeln()
      ..writeln('| Severity | Rule | Problem | Where |')
      ..writeln('| --- | --- | --- | --- |');
    for (final f in r.active.take(limit)) {
      b.writeln(
        '| ${f.severity.name} | ${f.rule.id} | '
        '**${escapeMarkdown(f.rule.title)}**: ${escapeMarkdown(f.message)} | '
        '${escapeMarkdown(f.location)} |',
      );
    }
    if (r.active.length > limit) {
      b
        ..writeln()
        ..writeln(
          '${r.active.length - limit} more findings are in the full report.',
        );
    }
  }
  final manual = r.withStatus(CheckStatus.manual);
  if (r.manualChecks.isNotEmpty || manual.isNotEmpty) {
    b
      ..writeln()
      ..writeln('## Not verified: needs a person')
      ..writeln();
    for (final c in manual) {
      b.writeln(
        '- [ ] ${escapeMarkdown(c.rule.title)}: ${escapeMarkdown(c.note ?? '')}',
      );
    }
    for (final m in r.manualChecks) {
      b.writeln('- [ ] ${escapeMarkdown(m.title)}');
    }
  }
  for (final note in r.notes) {
    b
      ..writeln()
      ..writeln('> ${escapeMarkdown(note)}');
  }
  b
    ..writeln()
    ..writeln(
      '${_count(r, CheckStatus.passed)} passed, '
      '${_count(r, CheckStatus.failed)} with findings, '
      '${_count(r, CheckStatus.skipped)} skipped, '
      '${_count(r, CheckStatus.error)} failed to run, '
      '${r.findings.length - r.active.length} findings suppressed. '
      '$disclaimer',
    );
  return b.toString();
}

int _count(AuditResult r, CheckStatus s) => r.withStatus(s).length;
