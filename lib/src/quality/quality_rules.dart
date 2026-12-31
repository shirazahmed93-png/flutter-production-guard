/// Code quality and test checks. Real static analysis is left to the Dart
/// analyzer; these rules only cover what it does not.
library;

import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import '../core/model.dart';
import '../core/process.dart';
import '../core/project.dart';
import '../core/rule.dart';

const _module = AuditModule.codeQuality;
const _category = AuditCategory.codeQuality;

/// Code quality rules.
final qualityRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-QLT-001',
      title: 'No lint rules configured',
      module: _module,
      category: _category,
      severity: Severity.medium,
      why:
          'Without analysis_options.yaml the analyzer reports only errors and '
          'misses unawaited futures, leaked contexts and similar bugs.',
      fix:
          'Add flutter_lints and "include: package:flutter_lints/flutter.yaml".',
      references: ['https://dart.dev/tools/analysis'],
    ),
    (context, report) {
      final text = context.project.read('analysis_options.yaml');
      if (text == null) {
        if (context.project.inWorkspace) {
          return report.notApplicable('May be set in the workspace root');
        }
        report.add('There is no analysis_options.yaml', key: 'missing');
      } else if (!RegExp(
        r'^[ \t]*(include|linter)[ \t]*:',
        multiLine: true,
      ).hasMatch(text)) {
        report.add(
          'analysis_options.yaml enables no lint rules',
          path: 'analysis_options.yaml',
          key: 'empty',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-QLT-002',
      title: 'TODO and FIXME comments',
      module: _module,
      category: _category,
      severity: Severity.info,
      why:
          'A summary, so that unfinished work is a decision and not a surprise.',
      fix: 'Finish the work or move it to your issue tracker.',
      references: ['https://dart.dev/tools/linter-rules/flutter_style_todos'],
    ),
    (context, report) {
      var todo = 0, fixme = 0;
      (String, int)? first;
      for (final path in context.project.libDart) {
        final source = context.project.dart(path);
        if (source == null) continue;
        for (final m in RegExp(
          r'\b(TODO|FIXME|HACK)\b',
        ).allMatches(source.comments)) {
          m[1] == 'TODO' ? todo++ : fixme++;
          if (first == null || m[1] == 'FIXME' && fixme == 1) {
            first = (path, source.lineAt(m.start));
          }
        }
      }
      if (first == null) return;
      report.add(
        '$todo TODO and $fixme FIXME or HACK comments in lib/',
        path: first.$1,
        line: first.$2,
        key: 'todo',
        severity: fixme > 0 ? Severity.low : Severity.info,
        confidence: Confidence.medium,
      );
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-QLT-003',
      title: 'Very large source file',
      module: _module,
      category: _category,
      severity: Severity.low,
      confidence: Confidence.low,
      why:
          'Large files are hard to review and test, and cause merge conflicts.',
      fix:
          'Split it by responsibility. Change the limit with '
          'code_quality.max_file_lines.',
      falsePositives: 'Files that are mostly data.',
    ),
    (context, report) {
      final limit = context.config.maxFileLines;
      for (final path in context.project.libDart) {
        final text = context.project.read(path);
        if (text == null) continue;
        final lines = '\n'.allMatches(text).length + 1;
        if (lines > limit) {
          report.add('$lines lines (limit $limit)', path: path, key: 'size');
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-QLT-004',
      title: 'print() in app code',
      module: _module,
      category: _category,
      severity: Severity.low,
      why: 'print() also writes to the device log in release builds.',
      fix:
          'Use a logger with levels, or debugPrint inside "if (kDebugMode)". '
          'The avoid_print lint catches new ones.',
      references: ['https://dart.dev/tools/linter-rules/avoid_print'],
    ),
    (context, report) {
      for (final path in context.project.libDart) {
        final source = context.project.dart(path);
        if (source == null) continue;
        final calls = RegExp(r'(?<![\w.$])print\s*\(')
            .allMatches(source.code)
            .where(
              // Skip a declaration such as `void print(`.
              (m) => !RegExp(r'(void|String|dynamic)\s+$').hasMatch(
                source.code.substring(
                  (m.start - 12).clamp(0, m.start),
                  m.start,
                ),
              ),
            )
            .toList();
        if (calls.isEmpty) continue;
        report.add(
          calls.length == 1
              ? '1 print() call'
              : '${calls.length} print() calls',
          path: path,
          line: source.lineAt(calls.first.start),
          key: 'print',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-QLT-005',
      title: 'File that nothing imports',
      module: _module,
      category: _category,
      severity: Severity.low,
      confidence: Confidence.low,
      why: 'Dead files mislead readers and still cost analysis time.',
      fix: 'Delete it, or import it where it belongs.',
      falsePositives:
          'Extra entry points and files used only by code generation. Every '
          'file with a main() counts as an entry point.',
    ),
    (context, report) {
      final project = context.project;
      if (!project.isApp) {
        return report.notApplicable('Packages export files for others');
      }
      final all = project.files
          .where((f) => f.startsWith('lib/') && f.endsWith('.dart'))
          .toSet();
      final reached = <String>{};
      final queue = [
        for (final f in project.files)
          if (f.endsWith('.dart') &&
              (!f.startsWith('lib/') ||
                  RegExp(r'\bmain\s*\(').hasMatch(project.dart(f)?.code ?? '')))
            f,
      ];
      final directive = RegExp(
        r'''^[ \t]*(?:import|export|part)\s+(?!of\b)["']([^"']+)["']([^;]*);''',
        multiLine: true,
      );
      while (queue.isNotEmpty) {
        final file = queue.removeLast();
        if (!reached.add(file)) continue;
        for (final m in directive.allMatches(project.read(file) ?? '')) {
          final uris = [
            m[1]!,
            // Conditional imports name more files.
            for (final c in RegExp(
              r'''["']([^"']+\.dart)["']''',
            ).allMatches(m[2]!))
              c[1]!,
          ];
          for (final uri in uris) {
            final String target;
            if (uri.startsWith('package:${project.name}/')) {
              target =
                  'lib/${uri.substring('package:${project.name}/'.length)}';
            } else if (uri.contains(':')) {
              continue;
            } else {
              target = p.posix.normalize(
                p.posix.join(p.posix.dirname(file), uri),
              );
            }
            if (all.contains(target)) queue.add(target);
          }
        }
      }
      if (!reached.any((f) => f.startsWith('lib/'))) {
        return report.skip('No entry point with a main() in lib/');
      }
      for (final file in all.difference(reached).toList()..sort()) {
        if (project.isGenerated(file)) continue;
        report.add(
          'Not reachable from any entry point',
          path: file,
          key: 'dead',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-QLT-010',
      title: 'Dart analyzer reports problems',
      module: _module,
      category: _category,
      severity: Severity.medium,
      needsTools: true,
      why:
          'Errors and warnings from "dart analyze" are the cheapest bugs to fix.',
      fix: 'Run "dart analyze" and fix what it lists.',
      references: ['https://dart.dev/tools/dart-analyze'],
    ),
    (context, report) async {
      final result = await _dart(context.project, const [
        'analyze',
        '--format=json',
      ]);
      if (result == null) return report.skip('The Dart SDK was not found');
      final line = result.stdout
          .split('\n')
          .where((l) => l.startsWith('{"version"'))
          .firstOrNull;
      if (line == null) return report.skip('dart analyze gave no JSON result');
      final diagnostics = (jsonDecode(line) as Map)['diagnostics'] as List;
      var shown = 0;
      final counts = <String, int>{};
      for (final d in diagnostics.cast<Map<String, Object?>>()) {
        final level = '${d['severity']}';
        counts[level] = (counts[level] ?? 0) + 1;
        if (level == 'INFO' || shown >= 50) continue;
        shown++;
        final location = d['location'] as Map<String, Object?>;
        final start =
            (location['range'] as Map<String, Object?>)['start']
                as Map<String, Object?>;
        report.add(
          '${d['problemMessage']} (${d['code']})',
          path: _projectPath(context.project, '${location['file']}'),
          line: start['line'] as int?,
          key: '${d['code']}',
          severity: level == 'ERROR' ? Severity.high : Severity.medium,
        );
      }
      final infos = counts['INFO'] ?? 0;
      if (infos > 0) {
        report.add(
          '$infos lint suggestions',
          key: 'infos',
          severity: Severity.info,
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-QLT-011',
      title: 'Files are not formatted',
      module: _module,
      category: _category,
      severity: Severity.low,
      needsTools: true,
      why: 'Consistent formatting keeps reviews about the code.',
      fix: 'Run "dart format .".',
      references: ['https://dart.dev/tools/dart-format'],
    ),
    (context, report) async {
      final project = context.project;
      final targets = [
        for (final d in const ['lib', 'test', 'bin', 'integration_test'])
          if (project.files.any((f) => f.startsWith('$d/'))) d,
      ];
      final result = await _dart(project, [
        'format',
        '--output=none',
        '--show=changed',
        ...targets,
      ]);
      if (result == null) return report.skip('The Dart SDK was not found');
      final changed = RegExp(
        r'^Changed ',
        multiLine: true,
      ).allMatches(result.stdout).length;
      if (changed > 0) {
        report.add('$changed file(s) need formatting', key: 'format');
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-TST-001',
      title: 'No automated tests',
      module: _module,
      category: AuditCategory.testing,
      severity: Severity.medium,
      why:
          'Without tests, every release depends on someone remembering to '
          'click through the app.',
      fix: 'Start with one widget test for your most important screen.',
      references: ['https://docs.flutter.dev/testing/overview'],
    ),
    (context, report) {
      final tests = context.project
          .where(RegExp(r'^(test|integration_test)/.*_test\.dart$'))
          .toList();
      if (tests.isEmpty) {
        report.add('There are no *_test.dart files', key: 'none');
        return;
      }
      if (tests.length == 1 &&
          (context.project.read(tests.single) ?? '').contains(
            'Counter increments smoke test',
          )) {
        report.add(
          'The only test is the one "flutter create" generated',
          path: tests.single,
          key: 'template',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-TST-002',
      title: 'Test coverage below your target',
      module: _module,
      category: AuditCategory.testing,
      severity: Severity.medium,
      why:
          'You set the target. The audit reads an existing coverage file and '
          'never runs your tests, because that would execute project code.',
      fix: 'Run "flutter test --coverage" before the audit and add tests.',
      references: ['https://docs.flutter.dev/testing/code-coverage'],
    ),
    (context, report) {
      final target = context.config.minCoverage;
      final text = Project.readBounded(
        p.join(context.project.root, 'coverage', 'lcov.info'),
      );
      if (text == null) {
        return target == null
            ? report.notApplicable('No coverage/lcov.info')
            : report.skip('Run "flutter test --coverage" first');
      }
      final percent = lineCoverage(text);
      if (percent == null) return report.skip('coverage/lcov.info is empty');
      if (target != null && percent < target) {
        report.add(
          'Line coverage is ${percent.toStringAsFixed(1)}%, the target is '
          '$target%',
          key: 'coverage',
        );
      } else {
        report.note = 'Line coverage is ${percent.toStringAsFixed(1)}%';
      }
    },
  ),
];

/// Line coverage in percent from an lcov report.
double? lineCoverage(String lcov) {
  var found = 0, hit = 0;
  for (final m in RegExp(r'^DA:\d+,(\d+)', multiLine: true).allMatches(lcov)) {
    found++;
    if (m[1] != '0') hit++;
  }
  return found == 0 ? null : hit * 100 / found;
}

/// Turns the absolute path from an external tool into a project path.
///
/// Tools report the real location, while the project may have been opened
/// through a link (`/tmp` on macOS) or a short name (`RUNNER~1` on Windows).
String _projectPath(Project project, String file) {
  String real(String path, FileSystemEntity entity) {
    try {
      return entity.resolveSymbolicLinksSync();
    } on FileSystemException {
      return path;
    }
  }

  return p.posix.joinAll(
    p.split(
      p.relative(
        real(file, File(file)),
        from: real(project.root, Directory(project.root)),
      ),
    ),
  );
}

Future<ToolOutput?> _dart(Project project, List<String> arguments) async {
  final dart = findExecutable('dart', untrusted: project.root);
  if (dart == null) return null;
  return runTool(dart, arguments, workingDirectory: project.root);
}
