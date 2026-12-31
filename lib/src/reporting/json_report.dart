/// JSON and SARIF reports.
library;

import 'dart:convert';

import '../core/engine.dart';
import '../core/model.dart';
import '../core/score.dart';

const _encoder = JsonEncoder.withIndent('  ');

/// Repository URL used in reports.
const toolUrl = 'https://github.com/shirazahmed93-png/flutter-production-guard';

/// Shown wherever a score is shown.
const disclaimer =
    'The score summarises automated checks of local files. It is not a '
    'guarantee of security or of store approval.';

/// The documented JSON report. See `doc/reports.md` for the schema.
String jsonReport(AuditResult r) =>
    '${_encoder.convert({
      'schemaVersion': 1,
      'tool': {'name': 'flutter_production_guard', 'version': r.toolVersion},
      'startedAt': r.startedAt.toUtc().toIso8601String(),
      'elapsedMs': r.elapsed.inMilliseconds,
      'offline': r.offline,
      'partial': r.partial,
      'project': {
        'name': r.projectName,
        'version': r.projectVersion,
        'kind': r.kind.name,
        'platforms': [for (final p in r.platforms) p.name],
      },
      'score': {
        'overall': r.score.overall,
        'cappedBy': r.score.cap?.name,
        'categories': [
          for (final c in r.score.categories) {'id': c.category.name, 'label': c.category.label, 'score': c.score, 'weight': Scorecard.categoryWeight[c.category], 'checks': c.checks, 'findings': c.findings},
        ],
        'disclaimer': disclaimer,
      },
      'counts': {for (final e in r.counts.entries) e.key.name: e.value},
      'findings': [for (final f in r.findings) findingJson(f)],
      'checks': [
        for (final c in r.checks) {'id': c.rule.id, 'title': c.rule.title, 'status': c.status.name, 'note': c.note},
      ],
      'manualChecks': [
        for (final m in r.manualChecks) {'title': m.title, 'detail': m.detail, 'url': m.url},
      ],
      'notes': r.notes,
      'licenses': r.licenses,
    })}\n';

/// JSON form of one finding.
Map<String, Object?> findingJson(Finding f) => {
  'ruleId': f.rule.id,
  'title': f.rule.title,
  'severity': f.severity.name,
  'confidence': f.confidence.name,
  'heuristic': f.confidence != Confidence.high,
  'category': f.rule.category.name,
  'message': f.message,
  'fix': f.fix,
  'path': f.path,
  'line': f.line,
  'fingerprint': f.fingerprint,
  'suppressed': f.suppression == null
      ? null
      : {
          'kind': f.suppression!.kind,
          'reason': f.suppression!.reason,
          'expires': f.suppression!.expires?.toIso8601String().substring(0, 10),
        },
};

/// SARIF 2.1.0 report for GitHub code scanning and similar tools.
///
/// [pathPrefix] is put in front of every path, for projects that are not at
/// the repository root.
String sarifReport(AuditResult r, {String pathPrefix = ''}) {
  final rules = [for (final c in r.checks) c.rule];
  final index = {for (final (i, rule) in rules.indexed) rule.id: i};
  final prefix = pathPrefix.isEmpty || pathPrefix.endsWith('/')
      ? pathPrefix
      : '$pathPrefix/';
  return '${_encoder.convert({
    r'$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
    'version': '2.1.0',
    'runs': [
      {
        'tool': {
          'driver': {
            'name': 'Flutter Production Guard',
            'semanticVersion': r.toolVersion,
            'informationUri': toolUrl,
            'rules': [for (final rule in rules) _sarifRule(rule)],
          },
        },
        'automationDetails': {'id': 'flutter-production-guard/'},
        'invocations': [
          {
            'executionSuccessful': r.withStatus(CheckStatus.error).isEmpty,
            'toolExecutionNotifications': [
              for (final c in r.withStatus(CheckStatus.error)) {
                  'level': 'warning',
                  'message': {'text': '${c.rule.id}: ${c.note}'},
                },
            ],
          },
        ],
        'results': [
          for (final f in r.findings) {
              'ruleId': f.rule.id,
              'ruleIndex': index[f.rule.id],
              'level': _level(f.severity),
              'message': {'text': '${f.message}. ${f.fix}'},
              // GitHub needs a location, so project-wide findings point at
              // the pubspec.
              'locations': [
                {
                  'physicalLocation': {
                    'artifactLocation': {'uri': Uri(path: '$prefix${f.path ?? 'pubspec.yaml'}').toString()},
                    'region': {'startLine': f.line ?? 1},
                  },
                },
              ],
              'partialFingerprints': {'flutterGuard/v1': f.fingerprint},
              'properties': {'severity': f.severity.name, 'confidence': f.confidence.name},
              if (f.suppression case final Suppression s) 'suppressions': [
                  {'kind': s.kind == 'inline' ? 'inSource' : 'external', 'justification': s.reason},
                ],
            },
        ],
      },
    ],
  })}\n';
}

String _level(Severity s) => switch (s) {
  Severity.critical || Severity.high => 'error',
  Severity.medium => 'warning',
  Severity.low || Severity.info => 'note',
};

Map<String, Object?> _sarifRule(RuleInfo rule) => {
  'id': rule.id,
  'name': rule.title
      .split(RegExp('[^A-Za-z0-9]+'))
      .where((w) => w.isNotEmpty)
      .map((w) => w[0].toUpperCase() + w.substring(1))
      .join(),
  'shortDescription': {'text': rule.title},
  'fullDescription': {'text': rule.why},
  'help': {
    'text':
        '${rule.why}\n\nFix: ${rule.fix}'
        '${rule.falsePositives.isEmpty ? '' : '\n\nPossible false positives: ${rule.falsePositives}'}',
  },
  if (rule.references.isNotEmpty) 'helpUri': rule.references.first,
  'defaultConfiguration': {'level': _level(rule.severity)},
  'properties': {
    // The schema wants unique tags, so this is a set first.
    'tags': {
      rule.module.configKey,
      if (rule.category == AuditCategory.security) 'security',
    }.toList(),
    'precision': switch (rule.confidence) {
      Confidence.high => 'high',
      Confidence.medium => 'medium',
      Confidence.low => 'low',
    },
    if (rule.category == AuditCategory.security)
      'security-severity': switch (rule.severity) {
        Severity.critical => '9.5',
        Severity.high => '8.0',
        Severity.medium => '5.5',
        Severity.low || Severity.info => '2.0',
      },
  },
};
