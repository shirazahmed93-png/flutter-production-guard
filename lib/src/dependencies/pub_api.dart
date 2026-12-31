/// Read-only client for the public pub.dev API.
///
/// Only package names that already come from pub.dev are ever sent. Nothing
/// about the project itself leaves the machine.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:pub_semver/pub_semver.dart';

/// Thrown when pub.dev cannot be reached or answers unexpectedly.
class PubApiException implements Exception {
  /// Creates an exception.
  const PubApiException(this.message);

  /// Explanation.
  final String message;

  @override
  String toString() => message;
}

/// Metadata of a published package.
class PackageMetadata {
  /// Creates metadata.
  const PackageMetadata({
    required this.name,
    required this.latest,
    required this.discontinued,
    required this.replacedBy,
    required this.retracted,
    required this.hasAdvisories,
  });

  /// Package name.
  final String name;

  /// Latest stable version.
  final Version latest;

  /// Whether the publisher marked it as discontinued.
  final bool discontinued;

  /// Suggested replacement.
  final String? replacedBy;

  /// Retracted versions.
  final Set<String> retracted;

  /// Whether pub.dev lists security advisories.
  final bool hasAdvisories;
}

/// A published security advisory.
class Advisory {
  /// Creates an advisory.
  const Advisory({
    required this.id,
    required this.aliases,
    required this.summary,
    required this.score,
    required this.fixed,
    required this.affects,
  });

  /// Parses one entry in the OSV format, for [package].
  factory Advisory.fromOsv(Map<String, Object?> json, String package) {
    final versions = <String>{};
    final ranges = <(Version, Version?, bool)>[];
    final fixed = <String>[];
    for (final affected in _maps(json['affected'])) {
      final pkg = affected['package'];
      if (pkg is! Map || pkg['name'] != package) continue;
      if (affected['versions'] case final List<Object?> list) {
        versions.addAll(list.whereType<String>());
      }
      for (final range in _maps(affected['ranges'])) {
        Version? from;
        for (final event in _maps(range['events'])) {
          if (event['introduced'] case final String s) {
            from = s == '0' ? Version.none : _version(s);
          }
          if (event['fixed'] case final String s) {
            fixed.add(s);
            if (from != null) ranges.add((from, _version(s), false));
            from = null;
          }
          if (event['last_affected'] case final String s) {
            if (from != null) ranges.add((from, _version(s), true));
            from = null;
          }
        }
        if (from != null) ranges.add((from, null, false));
      }
    }
    double? score;
    for (final s in _maps(json['severity'])) {
      if (s['score'] case final String vector) {
        score = cvss3BaseScore(vector) ?? score;
      }
    }
    return Advisory(
      id: '${json['id']}',
      aliases: [
        if (json['aliases'] case final List<Object?> list)
          ...list.whereType<String>(),
      ],
      summary: '${json['summary'] ?? 'No summary provided'}',
      score: score,
      fixed: fixed,
      affects: (version) =>
          versions.contains('$version') ||
          ranges.any(
            (r) =>
                version >= r.$1 &&
                (r.$2 == null || version < r.$2! || (r.$3 && version == r.$2)),
          ),
    );
  }

  /// Advisory ID, for example `GHSA-...`.
  final String id;

  /// Other IDs, for example a CVE.
  final List<String> aliases;

  /// One-line summary.
  final String summary;

  /// CVSS v3 base score, if published.
  final double? score;

  /// Versions that contain the fix.
  final List<String> fixed;

  /// Whether a version is affected.
  final bool Function(Version version) affects;

  static Iterable<Map<String, Object?>> _maps(Object? value) =>
      value is List ? value.whereType<Map<String, Object?>>() : const [];

  static Version? _version(String s) {
    try {
      return Version.parse(s);
    } on FormatException {
      return null;
    }
  }
}

/// CVSS v3.0/v3.1 base score, or null when [vector] is not one.
///
/// See https://www.first.org/cvss/v3.1/specification-document section 7.1.
double? cvss3BaseScore(String vector) {
  if (!vector.startsWith('CVSS:3.')) return null;
  final m = {
    for (final part in vector.split('/').skip(1))
      if (part.split(':') case [final k, final v]) k: v,
  };
  final changed = m['S'] == 'C';
  final av = const {'N': .85, 'A': .62, 'L': .55, 'P': .2}[m['AV']];
  final ac = const {'L': .77, 'H': .44}[m['AC']];
  final pr = (changed
      ? const {'N': .85, 'L': .68, 'H': .5}
      : const {'N': .85, 'L': .62, 'H': .27})[m['PR']];
  final ui = const {'N': .85, 'R': .62}[m['UI']];
  const impact = {'H': .56, 'L': .22, 'N': .0};
  final c = impact[m['C']], i = impact[m['I']], a = impact[m['A']];
  if ([av, ac, pr, ui, c, i, a].contains(null)) return null;
  final iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  final imp = changed
      ? 7.52 * (iss - .029) - 3.25 * math.pow(iss - .02, 15)
      : 6.42 * iss;
  if (imp <= 0) return 0;
  final exploit = 8.22 * av! * ac! * pr! * ui!;
  final raw = math.min(changed ? 1.08 * (imp + exploit) : imp + exploit, 10.0);
  // The specification's Roundup function, done on integers.
  final scaled = (raw * 100000).round();
  return scaled % 10000 == 0 ? scaled / 100000 : ((scaled ~/ 10000) + 1) / 10;
}

/// The two lookups the dependency rules need.
abstract interface class PubApi {
  /// Metadata for [name], or null when it is not published.
  Future<PackageMetadata?> metadata(String name);

  /// Advisories for [name].
  Future<List<Advisory>> advisories(String name);

  /// Releases network resources.
  void close();
}

/// [PubApi] over HTTPS.
class HttpPubApi implements PubApi {
  /// Creates a client. [base] can point at a test server.
  HttpPubApi({Uri? base}) : _base = base ?? Uri.https('pub.dev') {
    _client
      ..connectionTimeout = const Duration(seconds: 10)
      ..userAgent =
          'flutter_production_guard (+https://github.com/shirazahmed93-png/flutter-production-guard)';
  }

  static const _maxBytes = 20 * 1024 * 1024;

  /// Requests that run at the same time.
  ///
  /// `HttpClient.maxConnectionsPerHost` is not used for this: behind an HTTP
  /// proxy it leaves queued requests waiting until they time out.
  static const _parallel = 8;
  int _running = 0;
  final _waiting = <Completer<void>>[];

  final Uri _base;
  final _client = HttpClient();
  final _metadata = <String, Future<PackageMetadata?>>{};
  final _advisories = <String, Future<List<Advisory>>>{};

  @override
  Future<PackageMetadata?> metadata(String name) =>
      _metadata.putIfAbsent(name, () async {
        final json = await _get('/api/packages/$name');
        if (json == null) return null;
        final latest = json['latest'];
        final version = latest is Map ? latest['version'] : null;
        if (version is! String) {
          throw const PubApiException('pub.dev returned an unexpected answer');
        }
        return PackageMetadata(
          name: name,
          latest: Version.parse(version),
          discontinued: json['isDiscontinued'] == true,
          replacedBy: json['replacedBy'] as String?,
          retracted: {
            for (final v in Advisory._maps(json['versions']))
              if (v['retracted'] == true) '${v['version']}',
          },
          hasAdvisories: json['advisoriesUpdated'] != null,
        );
      });

  @override
  Future<List<Advisory>> advisories(String name) =>
      _advisories.putIfAbsent(name, () async {
        final json = await _get('/api/packages/$name/advisories');
        return [
          for (final a in Advisory._maps(json?['advisories']))
            if (a['withdrawn'] == null) Advisory.fromOsv(a, name),
        ];
      });

  Future<Map<String, Object?>?> _get(String path) async {
    // Package names are validated so a hostile lockfile cannot shape the URL.
    if (!RegExp(
      r'^/api/packages/[A-Za-z0-9_]+(/advisories)?$',
    ).hasMatch(path)) {
      throw const PubApiException('invalid package name');
    }
    if (_running >= _parallel) {
      final turn = Completer<void>();
      _waiting.add(turn);
      await turn.future;
    }
    _running++;
    try {
      return await _withRetry(path);
    } finally {
      _running--;
      if (_waiting.isNotEmpty) _waiting.removeAt(0).complete();
    }
  }

  Future<Map<String, Object?>?> _withRetry(String path) async {
    for (var attempt = 0; ; attempt++) {
      try {
        return await _once(
          _base.replace(path: path),
        ).timeout(const Duration(seconds: 20));
      } on PubApiException {
        rethrow;
      } on Object catch (e) {
        if (attempt >= 1) {
          throw PubApiException(
            'pub.dev could not be reached (${e.runtimeType})',
          );
        }
        await Future<void>.delayed(const Duration(milliseconds: 400));
      }
    }
  }

  Future<Map<String, Object?>?> _once(Uri uri) async {
    final request = await _client.getUrl(uri);
    request.headers.set(HttpHeaders.acceptHeader, 'application/json');
    final response = await request.close();
    if (response.statusCode == 404) {
      await response.drain<void>();
      return null;
    }
    if (response.statusCode != 200) {
      await response.drain<void>();
      throw PubApiException(
        'pub.dev answered with HTTP ${response.statusCode}',
      );
    }
    final bytes = <int>[];
    await for (final chunk in response) {
      bytes.addAll(chunk);
      if (bytes.length > _maxBytes) {
        throw const PubApiException('pub.dev answer was too large');
      }
    }
    final json = jsonDecode(utf8.decode(bytes));
    if (json is! Map<String, Object?>) {
      throw const PubApiException('pub.dev returned an unexpected answer');
    }
    return json;
  }

  @override
  void close() => _client.close(force: true);
}
