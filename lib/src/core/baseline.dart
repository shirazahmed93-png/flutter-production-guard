/// Baselines let an existing project adopt the tool without fixing everything
/// first: known findings stay visible but only new ones fail the audit.
library;

import 'dart:convert';

import 'model.dart';

/// A set of accepted findings.
class Baseline {
  /// Creates a baseline.
  Baseline(this._fingerprints, this.createdOn);

  /// Parses a baseline file. Throws [FormatException] when it is not one.
  factory Baseline.parse(String text) {
    final json = jsonDecode(text);
    if (json is! Map || json['version'] != 1 || json['findings'] is! List) {
      throw const FormatException('not a flutter_guard baseline');
    }
    return Baseline({
      for (final f in json['findings'] as List<Object?>)
        if (f is Map && f['fingerprint'] is String) f['fingerprint'] as String,
    }, '${json['created']}');
  }

  /// Default file name.
  static const fileName = 'flutter_guard_baseline.json';

  final Set<String> _fingerprints;

  /// Date the baseline was written.
  final String createdOn;

  /// Suppression for [finding] when it is part of the baseline.
  Suppression? suppressionFor(Finding finding) =>
      _fingerprints.contains(finding.fingerprint)
      ? Suppression(kind: 'baseline', reason: 'In the baseline of $createdOn')
      : null;

  /// Serialises [findings]. Only rule, path and fingerprint are stored.
  static String encode(Iterable<Finding> findings, DateTime now) =>
      '${const JsonEncoder.withIndent('  ').convert({
        'version': 1,
        'created': now.toIso8601String().substring(0, 10),
        'findings': [
          for (final f in findings) {'rule': f.rule.id, 'path': f.path, 'fingerprint': f.fingerprint},
        ],
      })}\n';
}
