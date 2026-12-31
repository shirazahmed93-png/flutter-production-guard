/// Security rules that read Dart and native source.
library;

import '../core/model.dart';
import '../core/project.dart';
import '../core/rule.dart';
import '../parsers/dart_source.dart';

const _module = AuditModule.security;
const _category = AuditCategory.security;

Iterable<(String, DartSource)> _sources(
  Project project,
  RuleReport report,
) sync* {
  if (project.libDart.isEmpty) {
    report.notApplicable('No Dart code in lib/');
  }
  for (final path in project.libDart) {
    final source = project.dart(path);
    if (source != null) yield (path, source);
  }
}

/// Names that hold a secret at run time, judged by their last words.
bool isSensitiveIdentifier(String identifier) {
  // kOptionPassword and similar constants hold a name, not a value.
  if (RegExp('^k[A-Z]').hasMatch(identifier)) return false;
  final words = identifier
      .replaceAllMapped(RegExp('([a-z0-9])([A-Z])'), (m) => '${m[1]} ${m[2]}')
      .replaceAll('_', ' ')
      .toLowerCase()
      .trim();
  return RegExp(
    r'(^| )(password|passwd|passphrase|secret|token|jwt|otp|cvv|cvc|credential|credentials|api ?key|private key|secret key|access key|encryption key|card number|ssn|aadhaar|mnemonic|seed phrase)$',
  ).hasMatch(words);
}

/// Security rules about code.
final codeSecurityRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-010',
      title: 'Unencrypted HTTP endpoint',
      module: _module,
      category: _category,
      severity: Severity.medium,
      confidence: Confidence.medium,
      why:
          'Plain HTTP can be read and changed by anyone on the network path. '
          'Android and iOS also block it by default in release builds.',
      fix: 'Use https://, or wss:// for sockets.',
      falsePositives:
          'URLs that are identifiers and never opened, and links the user '
          'taps. Localhost, private networks and XML namespaces are skipped.',
      references: ['https://mas.owasp.org/MASVS/08-MASVS-NETWORK/'],
    ),
    (context, report) {
      final url = RegExp(
        // Credentials before an @ are skipped, so they are never printed.
        r'^(http|ws)://(?:[^/\s]*@)?([^/\s:?#@]+)',
      );
      for (final (path, source) in _sources(context.project, report)) {
        for (final s in source.strings) {
          final m = url.firstMatch(s.text);
          if (m == null || isLocalOrIdentifierHost(m[2]!)) continue;
          report.add(
            '${m[1]}://${m[2]} is not encrypted',
            path: path,
            line: source.lineAt(s.start),
            key: '${m[1]}://${m[2]}',
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-011',
      title: 'TLS certificate check disabled',
      module: _module,
      category: _category,
      severity: Severity.critical,
      confidence: Confidence.medium,
      why:
          'Accepting every certificate turns HTTPS into plain HTTP for an '
          'attacker on the same network.',
      fix:
          'Remove the callback. For a private CA, add the certificate to a '
          'SecurityContext. For development, guard it with kDebugMode.',
      falsePositives:
          'Callbacks that compare the certificate before returning true are '
          'not reported. Code guarded by kDebugMode or an assert is skipped.',
      references: [
        'https://api.flutter.dev/flutter/dart-io/HttpClient/badCertificateCallback.html',
      ],
    ),
    (context, report) {
      final accept = RegExp(
        r'(?:badCertificateCallback|onBadCertificate)\s*(?:=|:)\s*'
        r'\([^)]{0,200}\)\s*(?:=>\s*true\b|\{\s*return\s+true\s*;)',
      );
      for (final (path, source) in _sources(context.project, report)) {
        for (final m in accept.allMatches(source.code)) {
          if (isDebugGuarded(source, m.start)) continue;
          report.add(
            'Every TLS certificate is accepted here',
            path: path,
            line: source.lineAt(m.start),
            key: 'accept-all',
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-012',
      title: 'Unsafe WebView setting',
      module: _module,
      category: _category,
      severity: Severity.high,
      confidence: Confidence.medium,
      why:
          'These settings let web content read local files, load insecure '
          'content into secure pages, or continue after a TLS error.',
      fix:
          'Remove the setting. If a page really needs it, load only bundled, '
          'trusted content in that WebView.',
      falsePositives: 'WebViews that only ever show content you bundle.',
      references: [
        'https://developer.android.com/privacy-and-security/risks/webview-unsafe-file-inclusion',
      ],
    ),
    (context, report) {
      final dart = {
        RegExp(r'\ballowUniversalAccessFromFileURLs\s*:\s*true\b'):
            'Local pages may read any origin',
        RegExp(r'\ballowFileAccessFromFileURLs\s*:\s*true\b'):
            'Local pages may read other local files',
        RegExp(r'MIXED_CONTENT_ALWAYS_ALLOW|MixedContentMode\.alwaysAllow\b'):
            'Secure pages may load insecure content',
        RegExp(r'ServerTrustAuthResponseAction\.PROCEED\b'):
            'The WebView continues after a TLS trust challenge',
      };
      for (final (path, source) in _sources(context.project, report)) {
        dart.forEach((re, message) {
          for (final m in re.allMatches(source.code)) {
            if (isDebugGuarded(source, m.start)) continue;
            report.add(
              message,
              path: path,
              line: source.lineAt(m.start),
              key: message,
            );
          }
        });
      }
      final native = {
        RegExp(
          r'setAllowUniversalAccessFromFileURLs\(\s*true|allowUniversalAccessFromFileURLs\s*=\s*true',
        ): 'Local pages may read any origin',
        RegExp(
          r'setAllowFileAccessFromFileURLs\(\s*true|allowFileAccessFromFileURLs\s*=\s*true',
        ): 'Local pages may read other local files',
        RegExp(r'onReceivedSslError[\s\S]{0,300}?\.proceed\(\)'):
            'The WebView continues after a TLS error',
      };
      for (final path in context.project.where(
        RegExp(r'^android/app/src/main/.*\.(kt|java)$'),
      )) {
        final text = context.project.read(path);
        if (text == null) continue;
        native.forEach((re, message) {
          for (final m in re.allMatches(text)) {
            report.add(
              message,
              path: path,
              line: '\n'.allMatches(text.substring(0, m.start)).length + 1,
              key: message,
            );
          }
        });
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-013',
      title: 'Sensitive value written to the log',
      module: _module,
      category: _category,
      severity: Severity.medium,
      confidence: Confidence.medium,
      why:
          'print and debugPrint also write in release builds. Device logs end '
          'up in bug reports, crash tools and shared machines.',
      fix: 'Remove the log line, or log that the value exists, not the value.',
      falsePositives:
          'Variables with a secret-looking name that hold something harmless.',
      references: [
        'https://owasp.org/www-project-mobile-top-10/2023-risks/m9-insecure-data-storage',
      ],
    ),
    (context, report) {
      final call = RegExp(
        r'(?<![\w.])(print|debugPrint|(?:developer\.)?log|(?:_?log(?:ger)?|Log)\.(?:d|i|w|e|t|v|info|fine|debug|warning|severe|trace))\s*\(',
      );
      for (final (path, source) in _sources(context.project, report)) {
        for (final m in call.allMatches(source.code)) {
          final end = source.closing(m.end - 1);
          if (end == null || isDebugGuarded(source, m.start)) continue;
          final arguments = source.code.substring(m.end, end - 1);
          final name = _loggedSecret(arguments);
          if (name == null) continue;
          report.add(
            '"$name" is passed to ${m[1]}()',
            path: path,
            line: source.lineAt(m.start),
            key: name,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-014',
      title: 'Secret stored in shared preferences',
      module: _module,
      category: _category,
      severity: Severity.medium,
      confidence: Confidence.medium,
      why:
          'Shared preferences are an unencrypted file. Backups and rooted or '
          'jailbroken devices expose it, and on the web it is localStorage.',
      fix:
          'Use flutter_secure_storage, which is backed by the Keychain and '
          'the Android Keystore.',
      falsePositives: 'Tokens that are not credentials, such as a push token.',
      references: ['https://pub.dev/packages/flutter_secure_storage'],
    ),
    (context, report) {
      if (!context.project
          .section('dependencies')
          .containsKey('shared_preferences')) {
        return report.notApplicable('shared_preferences is not used');
      }
      final call = RegExp(r'\.setString\s*\(');
      for (final (path, source) in _sources(context.project, report)) {
        for (final m in call.allMatches(source.code)) {
          final end = source.closing(m.end - 1);
          if (end == null) continue;
          final raw = source.text.substring(m.end, end - 1);
          final key = RegExp(
            r'''^\s*(?:["']([^"']+)["']|([\w.]+))''',
          ).firstMatch(raw);
          final name = (key?[1] ?? key?[2])?.split(RegExp(r'[.\-/:]')).last;
          if (name == null) continue;
          final words = name.replaceFirst(
            RegExp(r'_?(key|pref)$', caseSensitive: false),
            '',
          );
          if (RegExp(
            'fcm|push|device|apns|notification|page|sync|cancel',
            caseSensitive: false,
          ).hasMatch(name)) {
            continue;
          }
          if (!isSensitiveIdentifier(name) && !isSensitiveIdentifier(words)) {
            continue;
          }
          report.add(
            '"$name" is saved unencrypted',
            path: path,
            line: source.lineAt(m.start),
            key: name,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-015',
      title: 'Predictable random number used for a secret',
      module: _module,
      category: _category,
      severity: Severity.medium,
      confidence: Confidence.low,
      why:
          'Random() is predictable. Tokens and codes made with it can be guessed.',
      fix: 'Use Random.secure().',
      falsePositives: 'Names that only sound like a secret.',
      references: ['https://api.dart.dev/dart-math/Random/Random.secure.html'],
    ),
    (context, report) {
      final re = RegExp(
        r'(\w+)\s*(?:=|\([^)]{0,200}\)\s*(?:=>|\{))[^;]{0,200}?\bRandom\(\s*\)',
      );
      for (final (path, source) in _sources(context.project, report)) {
        for (final m in re.allMatches(source.code)) {
          if (!RegExp(
            r'(token|otp|nonce|salt|password|secret|passcode)',
            caseSensitive: false,
          ).hasMatch(m[1]!)) {
            continue;
          }
          report.add(
            '"${m[1]}" is made with Random()',
            path: path,
            line: source.lineAt(m.start),
            key: m[1],
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-016',
      title: 'Debug switch left on',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.medium,
      confidence: Confidence.medium,
      why:
          'Debug painting, slowed animations and WebView inspection are meant '
          'for development and reach users if they are switched on in code.',
      fix: 'Remove the assignment or wrap it in "if (kDebugMode)".',
      references: ['https://docs.flutter.dev/testing/code-debugging'],
    ),
    (context, report) {
      final re = RegExp(
        r'\b(debugPaintSizeEnabled|debugPaintBaselinesEnabled|debugPaintPointersEnabled|debugRepaintRainbowEnabled|showPerformanceOverlay)\s*[=:]\s*true\b'
        r'|\btimeDilation\s*=\s*(?!1(?:\.0)?\s*;)[\d.]+'
        r'|\bsetWebContentsDebuggingEnabled\(\s*true|\bisInspectable\s*[:=]\s*true\b|\benableDebugging\(\s*true',
      );
      for (final (path, source) in _sources(context.project, report)) {
        for (final m in re.allMatches(source.code)) {
          if (isDebugGuarded(source, m.start)) continue;
          final what = m[0]!.split(RegExp(r'[\s=:(]')).first;
          report.add(
            '$what is enabled',
            path: path,
            line: source.lineAt(m.start),
            key: what,
          );
        }
      }
    },
  ),
];

String? _loggedSecret(String arguments) {
  // The value of the last member in each access chain is what gets logged.
  final chain = RegExp(r'[A-Za-z_]\w*(?:\s*[?!]?\.\s*\w+)*(\s*\()?');
  for (final m in chain.allMatches(arguments)) {
    if (m[1] != null) continue; // A call: its result is unknown.
    final after = arguments.substring(m.end).trimLeft();
    // Named argument labels and null checks do not reveal the value.
    if (after.startsWith(':') && !after.startsWith('::')) continue;
    if (after.startsWith('==') ||
        after.startsWith('!=') ||
        after.startsWith('?') && !after.startsWith('??')) {
      continue;
    }
    final last = m[0]!.split(RegExp(r'[?!]?\.')).last.trim();
    if (isSensitiveIdentifier(last)) return last;
  }
  return null;
}

/// Whether [offset] is inside code that only runs in debug builds: a nearby
/// `if (kDebugMode)` block, an `assert`, or a `kDebugMode &&` condition.
bool isDebugGuarded(DartSource source, int offset) {
  final ranges = _guards[source] ??= _debugRanges(source);
  if (ranges.any((r) => offset >= r.$1 && offset < r.$2)) return true;
  final code = source.code;
  final lineStart = code.lastIndexOf('\n', offset > 0 ? offset - 1 : 0) + 1;
  return RegExp(
    r'\bkDebugMode\s*(&&|\?)[^;|]*$',
  ).hasMatch(code.substring(lineStart, offset));
}

final _guards = Expando<List<(int, int)>>();

List<(int, int)> _debugRanges(DartSource source) {
  final code = source.code;
  final ranges = <(int, int)>[];
  for (final m in RegExp(
    r'\bif\s*\(\s*(?:foundation\.)?(?:kDebugMode|!\s*(?:foundation\.)?kReleaseMode)\b([^)]{0,300})\)\s*|\bassert\s*(?=\()',
  ).allMatches(code)) {
    // "kDebugMode || other" also runs in release builds.
    if (m.end >= code.length || (m[1] ?? '').contains('||')) continue;
    final open = code[m.end];
    final end = open == '{' || open == '('
        ? source.closing(m.end)
        : code.indexOf(';', m.end) + 1;
    if (end != null && end > 0) ranges.add((m.end, end));
  }
  // `if (!kDebugMode) return;` protects the rest of its own block only.
  for (final m in RegExp(
    r'\bif\s*\(\s*(?:!\s*kDebugMode|kReleaseMode)\s*\)\s*\{?\s*return\b',
  ).allMatches(code)) {
    final end = source.enclosingBlockEnd(m.start);
    if (end != null) ranges.add((m.end, end));
  }
  return ranges;
}

/// Hosts that are never real remote endpoints.
bool isLocalOrIdentifierHost(String host) {
  final h = host.toLowerCase();
  if (h.contains(r'$') || !h.contains('.')) return true;
  if (RegExp(
    r'^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0)',
  ).hasMatch(h)) {
    return true;
  }
  return RegExp(
    r'(\.local|\.localhost|\.test|\.example|\.invalid|\.internal|\.lan)$'
    r'|(^|\.)example\.(com|org|net)$'
    r'|^(www\.)?(w3|xml|xmlsoap|openxmlformats|adobe|purl|xmlns|apache|gnu|opensource|unlicense|json-schema|schemas\.\w+)\.(org|com)$'
    r'|^(schemas?|ns|purl|specs|docs)\.'
    r'|^www\.(apple\.com|idpf\.org|daisy\.org)$',
  ).hasMatch(h);
}
