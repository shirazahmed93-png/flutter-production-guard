/// The documented scoring model. See `doc/scoring.md`.
library;

import 'dart:math' as math;

import 'model.dart';

/// Score of one category.
class CategoryScore {
  /// Creates a category score.
  const CategoryScore(this.category, this.score, this.checks, this.findings);

  /// Category.
  final AuditCategory category;

  /// 0 to 100, or null when no check in the category could run.
  final int? score;

  /// Checks that ran to a verdict.
  final int checks;

  /// Active findings.
  final int findings;
}

/// Overall result.
class Scorecard {
  /// Creates a scorecard.
  const Scorecard(this.overall, this.categories, this.cap);

  /// Computes the scorecard for [results].
  factory Scorecard.of(List<CheckResult> results) {
    final categories = <CategoryScore>[];
    var weighted = 0.0;
    var weights = 0;
    var worst = Severity.info;
    for (final category in AuditCategory.values) {
      final ran = [
        for (final r in results)
          if (r.rule.category == category &&
              (r.status == CheckStatus.passed ||
                  r.status == CheckStatus.failed ||
                  r.findings.isNotEmpty))
            r,
      ];
      var penalty = 0.0;
      var count = 0;
      for (final r in ran) {
        final active = r.findings.where((f) => f.active).toList();
        if (active.isEmpty) continue;
        count += active.length;
        final points = [
          for (final f in active)
            severityPoints[f.severity]! * confidenceFactor[f.confidence]!,
        ];
        // Repeats of one problem count, but at most double: fifty TODOs are
        // not fifty times as bad as one.
        penalty += math.min(
          points.fold(0.0, (a, b) => a + b),
          points.reduce(math.max) * repeatLimit,
        );
        for (final f in active) {
          if (f.confidence != Confidence.low && f.severity.atLeast(worst)) {
            worst = f.severity;
          }
        }
      }
      final score = ran.isEmpty ? null : (100 - penalty).clamp(0, 100).round();
      categories.add(CategoryScore(category, score, ran.length, count));
      if (score != null) {
        weighted += score * categoryWeight[category]!;
        weights += categoryWeight[category]!;
      }
    }
    if (weights == 0) return Scorecard(null, categories, null);
    final average = (weighted / weights).round();
    final cap = severityCap[worst];
    return Scorecard(
      cap == null ? average : math.min(average, cap),
      categories,
      cap != null && average > cap ? worst : null,
    );
  }

  /// Points deducted from a category per finding.
  static const severityPoints = {
    Severity.critical: 60.0,
    Severity.high: 25.0,
    Severity.medium: 10.0,
    Severity.low: 3.0,
    Severity.info: 0.0,
  };

  /// Multiplier for how sure the rule is.
  static const confidenceFactor = {
    Confidence.high: 1.0,
    Confidence.medium: 0.7,
    Confidence.low: 0.3,
  };

  /// One rule can deduct at most this many times its worst finding.
  static const repeatLimit = 2.0;

  /// Relative weight of each category.
  static const categoryWeight = {
    AuditCategory.security: 30,
    AuditCategory.release: 20,
    AuditCategory.platform: 15,
    AuditCategory.dependencies: 15,
    AuditCategory.configuration: 8,
    AuditCategory.testing: 7,
    AuditCategory.codeQuality: 5,
  };

  /// Highest overall score possible while a finding of this severity is open.
  static const severityCap = {Severity.critical: 39, Severity.high: 69};

  /// 0 to 100, or null when nothing could be assessed.
  final int? overall;

  /// Per-category scores.
  final List<CategoryScore> categories;

  /// The severity that capped the overall score, if one did.
  final Severity? cap;
}
