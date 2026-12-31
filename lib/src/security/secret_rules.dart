/// Rules about credentials and files that should not leave your machine.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart';

import '../core/model.dart';
import '../core/project.dart';
import '../core/redact.dart';
import '../core/rule.dart';

const _module = AuditModule.security;
const _category = AuditCategory.security;

/// Files whose secrets matter: anything that is, or could be, committed.
/// Ignored files are where local secrets belong.
Iterable<String> _exposed(Project project) =>
    project.textFiles.where((f) => project.git.state(f) != GitState.ignored);

String _exposure(Project project, String path) =>
    switch (project.git.state(path)) {
      GitState.tracked => 'It is committed to git.',
      GitState.untracked => 'It is not ignored, so the next commit can add it.',
      _ when !project.git.available =>
        'This folder is not a git repository. Leave the file out of any copy '
            'you share or commit.',
      _ => 'Git state is unknown.',
    };

int _lineAt(String text, int offset) =>
    '\n'.allMatches(text.substring(0, offset)).length + 1;

/// Identifies a credential, so that replacing one key with another is a new
/// finding. Only used for values random enough that a hash gives nothing away.
String _identity(String value) =>
    sha256.convert(utf8.encode(value)).toString().substring(0, 12);

/// Files that describe secret formats rather than contain secrets.
bool _isLockOrGenerated(String path) => RegExp(
  r'(^|/)(pubspec\.lock|package-lock\.json|Podfile\.lock|Package\.resolved|flutter_guard_baseline\.json)$|\.pbxproj$',
).hasMatch(path);

/// Whether [value] is an obvious stand-in.
bool isPlaceholder(String value) {
  final v = value.toLowerCase();
  if (RegExp(
    r'your|example|placeholder|change[_\-]?me|replace|dummy|sample|insert|todo|xxxx|\*\*\*|<.+>|\$\{|\$\(|\{\{|^test|fake|redacted|0123456789|1234567890|abcdef',
  ).hasMatch(v)) {
    return true;
  }
  return v.split('').toSet().length <= 3;
}

/// Security rules about secrets.
final secretRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-001',
      title: 'Provider credential in a project file',
      module: _module,
      category: _category,
      severity: Severity.critical,
      why:
          'The value matches the exact format of a live credential. Anyone who '
          'can read the repository, or unpack the app, can use it.',
      fix:
          'Revoke the credential at the provider first, then remove it. Keep '
          'server credentials on a server and call it from the app. Removing '
          'the line is not enough: it stays in git history.',
      falsePositives:
          'Documentation samples and revoked keys. Findings in tests and '
          'examples are reported one level lower.',
      references: [
        'https://owasp.org/www-project-mobile-top-10/2023-risks/m1-improper-credential-usage',
        'https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository',
      ],
    ),
    (context, report) {
      final project = context.project;
      final patterns = [for (final p in secretPatterns) (p, RegExp(p.source))];
      for (final path in _exposed(project)) {
        if (_isLockOrGenerated(path)) continue;
        final text = project.read(path);
        if (text == null) continue;
        for (final (pattern, re) in patterns) {
          for (final m in re.allMatches(text)) {
            final value = m[0]!;
            if (isPlaceholder(value)) continue;
            final test = Project.isTestPath(path);
            report.add(
              '${pattern.name} found (${Redactor.mask(value)}). '
              '${_exposure(project, path)}',
              path: path,
              line: _lineAt(text, m.start),
              key: '${pattern.name} ${_identity(value)}',
              severity: switch ((pattern.critical, test)) {
                (true, false) => Severity.critical,
                (true, true) || (false, false) => Severity.high,
                (false, true) => Severity.medium,
              },
              confidence: test ? Confidence.medium : Confidence.high,
            );
          }
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-002',
      title: 'Private key in a project file',
      module: _module,
      category: _category,
      severity: Severity.critical,
      why:
          'A private key proves identity. Whoever has it can sign, decrypt or '
          'log in as you.',
      fix:
          'Treat the key as compromised: replace it, then delete the file and '
          'purge it from git history.',
      falsePositives: 'Throwaway keys used only by tests.',
      references: [
        'https://owasp.org/www-project-mobile-top-10/2023-risks/m1-improper-credential-usage',
      ],
    ),
    (context, report) {
      final project = context.project;
      for (final path in _exposed(project)) {
        final text = project.read(path);
        if (text == null) continue;
        // Service accounts have their own, more specific rule.
        if (text.contains('"service_account"')) continue;
        for (final m in privateKeyHeader.allMatches(text)) {
          // A header with no key material after it is code that parses keys.
          final body = text
              .substring(m.end, (m.end + 200).clamp(0, text.length))
              .replaceAll(RegExp(r'\\n|\s'), '');
          if (!RegExp(r'^[A-Za-z0-9+/=:,\-]{40,}').hasMatch(body)) continue;
          final test = Project.isTestPath(path);
          report.add(
            'Private key found. ${_exposure(project, path)}',
            path: path,
            line: _lineAt(text, m.start),
            key: 'private-key ${_identity(body)}',
            severity: test ? Severity.medium : Severity.critical,
            confidence: test ? Confidence.medium : Confidence.high,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-003',
      title: 'Hardcoded value in a secret-looking variable',
      module: _module,
      category: _category,
      severity: Severity.high,
      confidence: Confidence.medium,
      why:
          'Strings compiled into a Flutter app can be read from the binary '
          'with standard tools. Obfuscation does not hide them.',
      fix:
          'Move the secret to a backend. For values that only differ per '
          'environment use --dart-define, but remember that those are also '
          'readable in the app.',
      falsePositives:
          'Public client identifiers and storage key names. The rule looks at '
          'the variable name and how random the value is, so it can be wrong '
          'in both directions.',
      references: [
        'https://mas.owasp.org/MASWE/MASVS-AUTH/MASWE-0005/',
        'https://docs.flutter.dev/deployment/obfuscate',
      ],
    ),
    _checkGenericSecrets,
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-004',
      title: 'Signing credential in the project folder',
      module: _module,
      category: _category,
      severity: Severity.critical,
      why:
          'With your keystore or certificate and its password, someone else '
          'can sign software as you.',
      fix:
          'Never delete your only copy: without the key you may be unable to '
          'update a published app. Back it up first, keep it outside the '
          'project or in .gitignore, and check that builds still work. If it '
          'was ever committed or shared, ask Google Play for an upload key '
          'reset, which needs Play App Signing.',
      references: [
        'https://docs.flutter.dev/deployment/android#sign-the-app',
        'https://support.google.com/googleplay/android-developer/answer/9842756',
      ],
    ),
    (context, report) {
      final project = context.project;
      final pattern = RegExp(
        r'\.(jks|keystore|p12|pfx|p8|mobileprovision|provisionprofile)$|(^|/)key\.properties$',
        caseSensitive: false,
      );
      for (final path in project.where(pattern)) {
        final state = project.git.state(path);
        if (state == GitState.ignored) continue;
        final test = Project.isTestPath(path);
        final profile = path.endsWith('provision') || path.endsWith('profile');
        // Every Android SDK generates the same debug keystore password.
        final debug = RegExp(r'(^|/)debug\.(keystore|jks)$').hasMatch(path);
        report.add(
          '${path.split('/').last} is a signing credential. '
          '${_exposure(project, path)}',
          path: path,
          key: 'signing',
          severity: debug || (profile && !test)
              ? Severity.low
              : test
              ? Severity.medium
              : switch (state) {
                  GitState.tracked => Severity.critical,
                  GitState.untracked => Severity.high,
                  _ when !project.git.available => Severity.low,
                  _ => Severity.medium,
                },
          confidence: state == GitState.unknown
              ? Confidence.medium
              : Confidence.high,
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-005',
      title: 'Environment file in the project folder',
      module: _module,
      category: _category,
      severity: Severity.high,
      why:
          '.env files collect credentials. Once committed, every clone and '
          'fork has them.',
      fix:
          'Run "git rm --cached" on the file, ignore it, commit an '
          '.env.example with empty values, and rotate anything it contained.',
      falsePositives: 'Files that hold only non-secret settings.',
      references: ['https://12factor.net/config'],
    ),
    (context, report) {
      final project = context.project;
      for (final path in project.where(RegExp(r'(^|/)\.env[^/]*$'))) {
        if (RegExp(
          r'example|sample|template|dist|\.dart$',
          caseSensitive: false,
        ).hasMatch(path.split('/').last)) {
          continue;
        }
        final state = project.git.state(path);
        if (state == GitState.ignored) continue;
        final names = [
          for (final m in RegExp(
            r'^[ \t]*(?:export[ \t]+)?(\w+)[ \t]*=[ \t]*\S',
            multiLine: true,
          ).allMatches(project.read(path) ?? ''))
            m[1]!,
        ];
        final risky = names.any(
          (n) => RegExp(
            'secret|token|password|key|private',
            caseSensitive: false,
          ).hasMatch(n),
        );
        report.add(
          '${path.split('/').last} sets ${names.length} variable(s)'
          '${risky ? ', including secret-looking names' : ''}. '
          '${_exposure(project, path)}',
          path: path,
          key: 'env',
          severity: Project.isTestPath(path)
              ? Severity.low
              : !project.git.available
              ? Severity.low
              : risky && state == GitState.tracked
              ? Severity.high
              : Severity.medium,
          confidence: state == GitState.unknown
              ? Confidence.medium
              : Confidence.high,
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-006',
      title: 'Sensitive file bundled into the app',
      module: _module,
      category: _category,
      severity: Severity.high,
      why:
          'Everything listed under flutter/assets is copied into the APK, IPA '
          'and web build unencrypted. Anyone can unzip it. This includes the '
          '.env file that flutter_dotenv loads.',
      fix:
          'Do not ship secrets as assets. If the file holds only public '
          'settings, prefer --dart-define-from-file, and suppress this '
          'finding with that reason.',
      falsePositives: '.env files that contain only public settings.',
      references: [
        'https://docs.flutter.dev/ui/assets/assets-and-images',
        'https://owasp.org/www-project-mobile-top-10/2023-risks/m1-improper-credential-usage',
      ],
    ),
    (context, report) {
      final project = context.project;
      final flutter = project.pubspecNode['flutter'];
      final assets = flutter is Map ? flutter['assets'] : null;
      if (assets is! List) return report.notApplicable('No assets declared');
      final sensitive = RegExp(
        r'(^|/)\.env[^/]*$|\.(jks|keystore|p12|pfx|p8|pem|key|env)$|service[_-]?account.*\.json$|(^|/)key\.properties$',
        caseSensitive: false,
      );
      for (final entry in assets) {
        final asset = switch (entry) {
          final String s => s,
          {'path': final String s} => s,
          _ => null,
        };
        if (asset == null || asset.startsWith('packages/')) continue;
        final matches = asset.endsWith('/')
            ? project.files.where(
                (f) =>
                    f.startsWith(asset) &&
                    !f.substring(asset.length).contains('/') &&
                    sensitive.hasMatch(f),
              )
            : [if (sensitive.hasMatch(asset)) asset];
        for (final file in matches) {
          final public = RegExp(
            r'example|sample|\.pub\.|public',
            caseSensitive: false,
          ).hasMatch(file.split('/').last);
          report.add(
            '$file ships inside the app and can be extracted from it',
            path: 'pubspec.yaml',
            line: _pubspecLine(project, asset),
            key: file,
            severity: public ? Severity.low : Severity.high,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-SEC-007',
      title: 'Google API key outside Firebase configuration',
      module: _module,
      category: _category,
      severity: Severity.medium,
      confidence: Confidence.medium,
      why:
          'Google API keys in Firebase config files are public identifiers and '
          'are not reported. Elsewhere they are usually for Maps, Places or '
          'Gemini, where an unrestricted key lets strangers spend your quota.',
      fix:
          'Restrict the key to your app ID and signing certificate and to the '
          'APIs it needs. Call paid AI and Places APIs through a backend.',
      falsePositives:
          'Keys that are already restricted. The restriction cannot be seen '
          'from the project.',
      references: [
        'https://firebase.google.com/docs/projects/api-keys',
        'https://cloud.google.com/docs/authentication/api-keys#securing',
      ],
    ),
    (context, report) {
      final project = context.project;
      for (final path in _exposed(project)) {
        if (_isLockOrGenerated(path) || project.read(path) == null) continue;
        final text = project.read(path)!;
        if (RegExp(
              r'google-services[^/]*\.json$|GoogleService-Info[^/]*\.plist$|firebase_options[^/]*\.dart$|(^|/)firebase[\w-]*\.json$',
            ).hasMatch(path) ||
            // Also covers --dart-define files with names such as
            // FIREBASE_API_KEY.
            RegExp(
              r'messaging_?sender_?id|gcm_defaultSenderId|"firebase\w*"\s*:',
              caseSensitive: false,
            ).hasMatch(text)) {
          continue;
        }
        for (final m in googleApiKey.allMatches(text)) {
          if (isPlaceholder(m[0]!)) continue;
          // Maps keys have to be in the native project or index.html.
          final expected = RegExp(
            r'AndroidManifest\.xml$|AppDelegate\.(swift|m)$|Info\.plist$|index\.html$|\.xcconfig$|strings\.xml$',
          ).hasMatch(path);
          report.add(
            expected
                ? 'Google API key in native configuration. That is normal for '
                      'Maps, as long as the key is restricted to this app.'
                : 'Google API key in source code',
            path: path,
            line: _lineAt(text, m.start),
            key: 'google-api-key',
            severity: expected || Project.isTestPath(path)
                ? Severity.low
                : Severity.medium,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-CFG-001',
      title: 'Sensitive or generated files are not ignored by git',
      module: _module,
      category: AuditCategory.configuration,
      severity: Severity.low,
      why:
          'Ignoring these paths up front is what stops a signing key or a '
          'local secret from being committed by accident.',
      fix: 'Add the listed entries to .gitignore.',
      falsePositives:
          'Repositories that ignore these files in a parent or global '
          'gitignore the audit cannot see.',
      references: ['https://dart.dev/tools/pub/private-files'],
    ),
    (context, report) {
      final project = context.project;
      final sources = [
        for (final f in project.where(RegExp(r'(^|/)\.gitignore$')))
          if (project.read(f) case final String text) text,
      ];
      if (sources.isEmpty) {
        report.add('There is no .gitignore', key: 'missing');
        return;
      }
      final entries = {
        for (final s in sources)
          for (final l in s.split('\n'))
            if (l.trim().isNotEmpty && !l.trim().startsWith('#')) l.trim(),
      };
      bool has(String pattern) => entries.any(RegExp(pattern).hasMatch);
      final missing = [
        if (!has(r'^/?\.dart_tool/?')) '.dart_tool/',
        if (!has(r'^(\*\*)?/?build/?')) 'build/',
        if (project.platforms.contains(AuditPlatform.android)) ...[
          if (!has(r'key\.properties|^\*\.properties')) 'key.properties',
          if (!has(r'\*\.jks')) '*.jks',
          if (!has(r'\*\.keystore')) '*.keystore',
        ],
        // Only worth saying when the project works with .env files at all.
        if (!has(r'\.env') &&
            (project.where(RegExp(r'(^|/)\.env')).isNotEmpty ||
                project
                    .section('dependencies')
                    .keys
                    .any(const {'flutter_dotenv', 'envied'}.contains)))
          '.env',
      ];
      if (missing.isNotEmpty) {
        report.add(
          'Not ignored: ${missing.join(', ')}',
          path: project.exists('.gitignore') ? '.gitignore' : null,
          key: 'entries',
        );
      }
    },
  ),
];

int? _pubspecLine(Project project, String asset) {
  final lines = project.read('pubspec.yaml')?.split('\n') ?? const [];
  final index = lines.indexWhere((l) => l.contains(asset));
  return index < 0 ? null : index + 1;
}

final _secretName = RegExp(
  r'(secret|passw(?:or)?d|passphrase|(?:api|secret|private|access|auth|encryption|signing|master|server|client|admin|service|jwt|aes|hmac)[_\-.]?(?:key|token|secret)|(?:bearer|refresh|bot|auth|access)[_\-.]?token)s?$',
  caseSensitive: false,
);

bool _looksSecret(String name, String value) {
  if (isPlaceholder(value) || value.contains(RegExp(r'\s'))) return false;
  final password = RegExp('pass', caseSensitive: false).hasMatch(name);
  if (value.length < (password ? 8 : 16)) return false;
  // Identifiers, paths, URLs and asset names are not secrets.
  if (RegExp(r'^(https?|wss?|file|package|assets?)[:/]').hasMatch(value)) {
    return false;
  }
  if (RegExp(r'^[A-Za-z]+([_.\-/ ]?[A-Za-z]+)*$').hasMatch(value)) return false;
  final digits = value.contains(RegExp(r'\d'));
  final letters = value.contains(RegExp('[A-Za-z]'));
  return digits && letters && entropy(value) >= (password ? 2.5 : 3.2);
}

void _checkGenericSecrets(AuditContext context, RuleReport report) {
  final project = context.project;
  void add(String path, int line, String name, String value) {
    final test = Project.isTestPath(path);
    final signing =
        RegExp(r'\.(properties|gradle|kts)$').hasMatch(path) &&
        RegExp(
          r'(store|key|alias|signing)[_\-.]?pass',
          caseSensitive: false,
        ).hasMatch(name);
    report.add(
      '"${name.length > 60 ? name.substring(0, 60) : name}" is set to a literal '
      'value (${Redactor.mask(value)}). ${_exposure(project, path)}',
      path: path,
      line: line,
      key: name,
      severity: test
          ? Severity.low
          // A build password does not ship in the app. Without git it is a
          // risk only once the folder is shared.
          : signing && !project.git.available
          ? Severity.medium
          : Severity.high,
      confidence: test ? Confidence.low : Confidence.medium,
      fix: signing
          ? 'Move it to android/key.properties (ignored by git) or to the '
                'gradle.properties in your user folder. Keep a safe copy of the '
                'password. Change it if the file was ever shared.'
          : null,
    );
  }

  final assignment = RegExp(
    r'''["']?([A-Za-z_][\w.\-]{2,60})["']?\s*(?:=>|[:=])\s*(["']?)([^\s"',;<>]{8,200})\2''',
  );
  for (final path in _exposed(project)) {
    if (_isLockOrGenerated(path) ||
        RegExp(
          r'\.(md|pbxproj|arb|html|cmake|h|podspec)$|google-services[^/]*\.json$|GoogleService-Info[^/]*\.plist$|firebase_options[^/]*\.dart$|(^|/)\.gitignore$',
        ).hasMatch(path)) {
      continue;
    }
    if (path.endsWith('.dart')) {
      if (project.isGenerated(path)) continue;
      final source = project.dart(path);
      if (source == null) continue;
      for (final s in source.strings) {
        if (s.interpolated) continue;
        final from = (s.start - 100).clamp(0, s.start);
        final before = source.text.substring(from, s.start);
        final m = RegExp(
          r'''(?:(\w+)|["']([\w\-]+)["'])\s*(?:=|:|\?\?=?)\s*$''',
        ).firstMatch(before);
        final name = m?[1] ?? m?[2];
        if (name == null || !_secretName.hasMatch(name)) continue;
        if (_known(s.text) || !_looksSecret(name, s.text)) continue;
        add(path, source.lineAt(s.start), name, s.text);
      }
      continue;
    }
    final text = project.read(path);
    if (text == null) continue;
    final service = text.contains('"service_account"');
    if (service) continue;
    final lines = text.split('\n');
    for (final (i, line) in lines.indexed) {
      if (line.length > 2000 || RegExp(r'^\s*(#|//)').hasMatch(line)) continue;
      for (final m in assignment.allMatches(line)) {
        final name = m[1]!, value = m[3]!;
        if (!_secretName.hasMatch(name) || _known(value)) continue;
        // Unquoted values in code are expressions, not literals.
        final code = RegExp(
          r'\.(kt|java|swift|m|mm|js|mjs|cjs|ts|gradle|kts|py|rb|cc|cpp|sh|ps1)$',
        ).hasMatch(path);
        if (code && m[2]!.isEmpty) continue;
        if (!_looksSecret(name, value)) continue;
        add(path, i + 1, name, value);
      }
    }
  }
}

/// Values already covered by a more precise rule.
bool _known(String value) =>
    googleApiKey.hasMatch(value) ||
    secretPatterns.any((p) => RegExp(p.source).hasMatch(value));
