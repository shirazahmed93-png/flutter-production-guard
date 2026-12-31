/// Checks for Firebase projects. Everything here reads local files. What is
/// actually deployed is listed as a manual check instead.
library;

import '../core/model.dart';
import '../core/policy.dart';
import '../core/project.dart';
import '../core/rule.dart';
import '../parsers/firebase_rules.dart';
import '../parsers/plist.dart';
import '../security/code_rules.dart';

const _module = AuditModule.firebase;
const _security = AuditCategory.security;

/// Whether the app uses any Firebase package.
bool usesFirebase(Project p) => p
    .section('dependencies')
    .keys
    .any((d) => d.startsWith('firebase_') || d.startsWith('cloud_f'));

/// Rules files with their service, from `firebase.json` and by name.
Map<String, String> _rulesFiles(Project project) {
  final out = <String, String>{};
  for (final f in project.where(RegExp(r'\.rules$'))) {
    if (Project.isTestPath(f)) continue;
    final text = project.read(f);
    if (text == null) continue;
    if (text.contains('service cloud.firestore')) out[f] = 'Firestore';
    if (text.contains('service firebase.storage')) out[f] = 'Storage';
  }
  return out;
}

/// Firebase rules.
final firebaseRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-001',
      title: 'Security rules allow public access',
      module: _module,
      category: _security,
      severity: Severity.critical,
      why:
          'The Firebase config in your app is public, so security rules are '
          'the only thing between the internet and your data. "if true" lets '
          'anyone in without signing in.',
      fix:
          'Require request.auth and check that the user owns the document, '
          'for example "allow read, write: if request.auth.uid == userId".',
      falsePositives:
          'Public read of content that is meant to be public. That is '
          'reported as medium. Suppress it with a reason.',
      references: [
        'https://firebase.google.com/docs/rules/insecure-rules',
        'https://firebase.google.com/docs/firestore/security/rules-conditions',
      ],
    ),
    (context, report) {
      final files = _rulesFiles(context.project);
      if (files.isEmpty) return report.notApplicable('No rules files');
      files.forEach((path, service) {
        for (final s in parseFirebaseRules(context.project.read(path)!)) {
          if (!s.isPublic) continue;
          final createOnly =
              s.writes &&
              !s.operations.any(const {'write', 'update', 'delete'}.contains);
          final everything = s.coversEverything;
          report.add(
            '$service: anyone can ${_verbs(s)} ${_target(s)}',
            path: path,
            line: s.line,
            key: '${s.path} ${s.operations.join(',')}',
            severity: s.writes
                ? (createOnly && !everything
                      ? Severity.high
                      : Severity.critical)
                : (everything ? Severity.critical : Severity.medium),
          );
        }
      });
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-002',
      title: 'Security rules are still in test mode',
      module: _module,
      category: _security,
      severity: Severity.critical,
      why:
          'Test mode opens the whole database until a date and then locks '
          'every user out. Both are bad in production.',
      fix: 'Replace the time limit with rules based on request.auth.',
      references: ['https://firebase.google.com/docs/rules/insecure-rules'],
    ),
    (context, report) {
      final files = _rulesFiles(context.project);
      if (files.isEmpty) return report.notApplicable('No rules files');
      files.forEach((path, service) {
        for (final s in parseFirebaseRules(context.project.read(path)!)) {
          final expiry = s.testModeExpiry;
          if (expiry == null) continue;
          final date = expiry.toIso8601String().substring(0, 10);
          final over = !context.now.isBefore(expiry);
          report.add(
            over
                ? '$service: test mode ended on $date, so these rules now deny '
                      'every request'
                : '$service: anyone can ${_verbs(s)} ${_target(s)} until $date',
            path: path,
            line: s.line,
            key: s.path,
            severity: over ? Severity.high : Severity.critical,
          );
        }
      });
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-003',
      title: 'Any signed-in user can reach every document',
      module: _module,
      category: _security,
      severity: Severity.high,
      confidence: Confidence.medium,
      why:
          'If sign-up is open, "signed in" means "anyone with an email '
          'address". One user can then read or change another user\'s data.',
      fix:
          'Compare request.auth.uid with an owner field or the document path, '
          'or check a role stored in custom claims.',
      falsePositives: 'Internal tools where accounts are created by an admin.',
      references: ['https://firebase.google.com/docs/rules/insecure-rules'],
    ),
    (context, report) {
      final files = _rulesFiles(context.project);
      if (files.isEmpty) return report.notApplicable('No rules files');
      files.forEach((path, service) {
        for (final s in parseFirebaseRules(context.project.read(path)!)) {
          if (!s.isAnySignedIn || (!s.coversEverything && !s.writes)) continue;
          report.add(
            '$service: any signed-in user can ${_verbs(s)} ${_target(s)}',
            path: path,
            line: s.line,
            key: '${s.path} ${s.operations.join(',')}',
            severity: s.coversEverything ? Severity.high : Severity.medium,
          );
        }
      });
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-004',
      title: 'Realtime Database rules allow public access',
      module: _module,
      category: _security,
      severity: Severity.critical,
      why:
          'A ".read" or ".write" of true opens that part of the database to '
          'everyone.',
      fix: 'Use conditions on auth, for example "auth.uid === \$uid".',
      references: ['https://firebase.google.com/docs/database/security'],
    ),
    (context, report) {
      final files = context.project
          .where(RegExp(r'(^|/)database\.rules(\.\w+)?\.json$'))
          .toList();
      if (files.isEmpty) return report.notApplicable('No rules files');
      for (final path in files) {
        // The format allows comments, which JSON does not, so read it as text.
        final text = context.project.read(path) ?? '';
        for (final m in RegExp(
          r'"\.(read|write)"\s*:\s*"?true"?\s*[,}\n]',
        ).allMatches(text)) {
          report.add(
            'Realtime Database: ".${m[1]}" is true for everyone',
            path: path,
            line: '\n'.allMatches(text.substring(0, m.start)).length + 1,
            key: m[1],
            severity: m[1] == 'write' ? Severity.critical : Severity.high,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-005',
      title: 'Service account key in the project',
      module: _module,
      category: _security,
      severity: Severity.critical,
      why:
          'A service account key bypasses all security rules and usually has '
          'admin access to the whole Firebase project.',
      fix:
          'Delete the key in Google Cloud IAM now, then remove the file and '
          'purge it from git history. Use workload identity in CI.',
      references: [
        'https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys',
      ],
    ),
    (context, report) {
      final project = context.project;
      for (final path in project.textFiles) {
        final text = project.read(path);
        if (text == null ||
            !RegExp(
              r'''["']type["']\s*:\s*["']service_account["']''',
            ).hasMatch(text) ||
            !RegExp(
              r'private_key["\x27]\s*:\s*["\x27]-----BEGIN',
            ).hasMatch(text)) {
          continue;
        }
        final state = project.git.state(path);
        report.add(
          state == GitState.ignored
              ? 'Service account key on disk. Git ignores it, but it sits in '
                    'the project folder'
              : 'Service account key that '
                    '${state == GitState.tracked ? 'is committed to git' : 'git does not ignore'}',
          path: path,
          key: 'service-account',
          severity: state == GitState.ignored
              ? Severity.medium
              : Severity.critical,
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-006',
      title: 'Security rules are not in version control',
      module: _module,
      category: AuditCategory.configuration,
      severity: Severity.medium,
      confidence: Confidence.medium,
      why:
          'Rules that exist only in the console cannot be reviewed, tested or '
          'rolled back, and this audit cannot see them.',
      fix: 'Run "firebase init firestore storage" and commit the rules files.',
      falsePositives: 'The rules live in a separate backend repository.',
      references: ['https://firebase.google.com/docs/rules/manage-deploy'],
    ),
    (context, report) {
      final project = context.project;
      final deps = project.section('dependencies');
      final services = {
        'cloud_firestore': 'Firestore',
        'firebase_storage': 'Storage',
      };
      if (!services.keys.any(deps.containsKey)) {
        return report.notApplicable('Firestore and Storage are not used');
      }
      final present = _rulesFiles(project).values.toSet();
      services.forEach((package, service) {
        if (deps.containsKey(package) && !present.contains(service)) {
          report.add(
            'The app uses $package, but there is no $service rules file here',
            path: 'pubspec.yaml',
            line: project.sectionLine('dependencies', package),
            key: service,
          );
        }
      });
      final config = project.json('firebase.json');
      for (final key in const ['firestore', 'storage']) {
        final section = config?[key];
        final sections = section is List ? section : [section];
        for (final s in sections) {
          final file = s is Map ? s['rules'] : null;
          if (file is String && !project.exists(file)) {
            report.add(
              'firebase.json points to $file, which does not exist',
              path: 'firebase.json',
              key: file,
              confidence: Confidence.high,
            );
          }
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-007',
      title: 'Cloud Functions use a retired Node.js version',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      why:
          'After the decommission date Google blocks new deployments on that '
          'runtime and may disable functions that still use it.',
      fix: 'Raise "engines.node" in the functions package.json and redeploy.',
      references: [Policy.nodeSource],
    ),
    (context, report) {
      final project = context.project;
      final path = project
          .where(RegExp(r'^(\w+/)?functions/package\.json$'))
          .firstOrNull;
      if (path == null) return report.notApplicable('No functions directory');
      final engines = project.json(path)?['engines'];
      final node = engines is Map ? '${engines['node'] ?? ''}' : '';
      final major = int.tryParse(RegExp(r'\d+').firstMatch(node)?[0] ?? '');
      if (major == null) {
        return report.manual('engines.node is not set in $path');
      }
      final dates = Policy.nodeDecommission[major];
      if (dates == null) return;
      final (deprecated, decommissioned) = dates;
      final today = context.now.toIso8601String().substring(0, 10);
      if (today.compareTo(decommissioned) >= 0) {
        report.add(
          'Node.js $major was decommissioned on $decommissioned',
          path: path,
          key: 'node',
        );
      } else if (today.compareTo(deprecated) >= 0) {
        report.add(
          'Node.js $major is deprecated and stops working on $decommissioned',
          path: path,
          key: 'node',
          severity: Severity.medium,
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-008',
      title: 'HTTP function without an authentication check',
      module: _module,
      category: _security,
      severity: Severity.medium,
      confidence: Confidence.low,
      why:
          'onRequest functions are public URLs. Anyone can call them unless '
          'the code verifies the caller.',
      fix:
          'Use onCall with enforceAppCheck, or verify an ID token at the top '
          'of the handler.',
      falsePositives:
          'Webhooks that verify a signature in another file, and endpoints '
          'that are public on purpose.',
      references: [
        'https://firebase.google.com/docs/functions/http-events',
        'https://firebase.google.com/docs/functions/callable',
      ],
    ),
    (context, report) {
      final files = context.project
          .where(RegExp(r'(^|/)functions/(?!lib/|node_modules/).*\.(ts|js)$'))
          .where((f) => !Project.isTestPath(f) && !f.endsWith('.d.ts'));
      if (files.isEmpty) return report.notApplicable('No functions source');
      for (final path in files) {
        final text = context.project.read(path);
        if (text == null) continue;
        final m = RegExp(r'\bonRequest\s*\(').firstMatch(text);
        if (m == null) continue;
        if (RegExp(
          'verifyIdToken|verifyToken|authorization|x-hub-signature|constructEvent|signature|verifySession|app\\s*\\)',
          caseSensitive: false,
        ).hasMatch(text)) {
          continue;
        }
        report.add(
          'onRequest handler with no visible authentication check',
          path: path,
          line: '\n'.allMatches(text.substring(0, m.start)).length + 1,
          key: 'onRequest',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-009',
      title: 'App Check is not set up',
      module: _module,
      category: _security,
      severity: Severity.low,
      confidence: Confidence.medium,
      why:
          'App Check blocks traffic that does not come from your real app, '
          'which limits abuse of your backend and your bill.',
      fix:
          'Add firebase_app_check, activate it at start-up, then turn on '
          'enforcement in the console.',
      references: [
        'https://firebase.google.com/docs/app-check/flutter/default-providers',
      ],
    ),
    (context, report) {
      final project = context.project;
      final deps = project.section('dependencies');
      const backends = {
        'cloud_firestore',
        'firebase_storage',
        'firebase_database',
        'cloud_functions',
        'firebase_auth',
        'firebase_ai',
        'firebase_vertexai',
      };
      if (!deps.keys.any(backends.contains)) {
        return report.notApplicable('No Firebase backend service is used');
      }
      if (!deps.containsKey('firebase_app_check')) {
        report.add(
          'Firebase backend services are used without firebase_app_check',
          path: 'pubspec.yaml',
          key: 'missing',
        );
        return;
      }
      var activated = false;
      final debug = RegExp(
        r'(AndroidProvider|AppleProvider)\.debug\b|\b(AndroidDebugProvider|AppleDebugProvider|WebDebugProvider)\s*\(',
      );
      for (final path in project.libDart) {
        final source = project.dart(path);
        if (source == null) continue;
        if (RegExp(
          r'FirebaseAppCheck\b[\s\S]{0,80}?\.activate\s*\(',
        ).hasMatch(source.code)) {
          activated = true;
        }
        for (final m in debug.allMatches(source.code)) {
          if (isDebugGuarded(source, m.start) ||
              // `kDebugMode ? debug : playIntegrity` across lines.
              RegExp(r'kDebugMode|kReleaseMode|isDebug|kProfileMode').hasMatch(
                source.code.substring(
                  (m.start - 200).clamp(0, m.start),
                  m.start,
                ),
              )) {
            continue;
          }
          report.add(
            'The App Check debug provider is used without a debug-mode check',
            path: path,
            line: source.lineAt(m.start),
            key: 'debug-provider',
            severity: Severity.high,
          );
        }
      }
      if (!activated) {
        report.add(
          'firebase_app_check is a dependency, but activate() is never called',
          path: 'pubspec.yaml',
          line: project.sectionLine('dependencies', 'firebase_app_check'),
          key: 'not-activated',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-010',
      title: 'Firebase emulator used outside debug mode',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      confidence: Confidence.medium,
      why:
          'A release build that points at localhost cannot reach Firebase at '
          'all.',
      fix: 'Wrap the call in "if (kDebugMode)" or an environment check.',
      falsePositives:
          'Calls guarded by your own flag. Any if-statement just above the '
          'call lowers the confidence.',
      references: ['https://firebase.google.com/docs/emulator-suite'],
    ),
    (context, report) {
      if (!usesFirebase(context.project)) return report.notApplicable();
      final re = RegExp(
        r'\.(useFirestoreEmulator|useAuthEmulator|useStorageEmulator|useFunctionsEmulator|useDatabaseEmulator)\s*\(',
      );
      for (final path in context.project.libDart) {
        final source = context.project.dart(path);
        if (source == null) continue;
        for (final m in re.allMatches(source.code)) {
          if (isDebugGuarded(source, m.start)) continue;
          final above = source.code.substring(
            (m.start - 400).clamp(0, m.start),
            m.start,
          );
          final guarded = RegExp(r'\bif\s*\(').hasMatch(above);
          report.add(
            '${m[1]}() is not limited to debug builds',
            path: path,
            line: source.lineAt(m.start),
            key: m[1],
            severity: guarded ? Severity.low : Severity.high,
            confidence: guarded ? Confidence.low : Confidence.medium,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-011',
      title: 'Firebase configuration files disagree',
      module: _module,
      category: AuditCategory.configuration,
      severity: Severity.high,
      why:
          'If the config belongs to another project or app ID, the app talks '
          'to the wrong backend, or push and sign-in fail in release.',
      fix: 'Run "flutterfire configure" again for the project you want.',
      falsePositives:
          'Flavours that swap config files at build time. Files in flavour '
          'folders are not compared.',
      references: ['https://firebase.google.com/docs/flutter/setup'],
    ),
    (context, report) {
      final project = context.project;
      final ids = <String, String>{};
      const android = 'android/app/google-services.json';
      const ios = 'ios/Runner/GoogleService-Info.plist';
      final json = project.json(android);
      if (json != null) {
        final info = json['project_info'];
        if (info is Map && info['project_id'] is String) {
          ids[android] = info['project_id'] as String;
        }
        final packages = {
          if (json['client'] case final List<Object?> clients)
            for (final c in clients)
              if (c case {
                'client_info': {
                  'android_client_info': {'package_name': final String name},
                },
              })
                name,
        };
        final appId = project.gradle
            ?.find(const ['android', 'defaultConfig'])
            .map((b) => b.value(const ['applicationId'])?.asString)
            .nonNulls
            .firstOrNull;
        if (appId != null &&
            packages.isNotEmpty &&
            !packages.contains(appId) &&
            // A suffix per flavour can complete the ID.
            !packages.any((p) => p.startsWith('$appId.'))) {
          report.add(
            'applicationId "$appId" is not in google-services.json',
            path: android,
            key: 'package',
          );
        }
      }
      if (project.read(ios) case final String text) {
        final plist = Plist.parse(text);
        if (plist['PROJECT_ID'] case final String id) ids[ios] = id;
        final pbx = project.read('ios/Runner.xcodeproj/project.pbxproj');
        if (pbx != null &&
            !pbx.contains('GoogleService-Info.plist') &&
            !project.exists('lib/firebase_options.dart')) {
          report.add(
            'GoogleService-Info.plist is not part of the Xcode project, so it '
            'will not be in the app',
            path: ios,
            key: 'not-in-xcode',
          );
        }
      }
      if (project.read('lib/firebase_options.dart') case final String text) {
        final found = {
          for (final m in RegExp(
            r'''projectId:\s*["']([\w-]+)["']''',
          ).allMatches(text))
            m[1]!,
        };
        if (found.length == 1) ids['lib/firebase_options.dart'] = found.first;
        if (found.length > 1) {
          report.add(
            'firebase_options.dart mixes ${found.length} projects: '
            '${found.join(', ')}',
            path: 'lib/firebase_options.dart',
            key: 'mixed',
          );
        }
      }
      if (ids.isEmpty && report.findings.isEmpty) {
        return report.notApplicable('No Firebase configuration files');
      }
      if (ids.values.toSet().length > 1) {
        report.add(
          'Different Firebase projects: '
          '${ids.entries.map((e) => '${e.key} uses ${e.value}').join('; ')}',
          path: ids.keys.last,
          key: 'project',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-FIR-012',
      title: 'Only one Firebase environment',
      module: _module,
      category: AuditCategory.configuration,
      severity: Severity.info,
      confidence: Confidence.low,
      why:
          'With one project for development and production, a test script or a '
          'bad rules deploy hits real users.',
      fix:
          'Create a second Firebase project and add it with "firebase use '
          '--add", or use Flutter flavours.',
      references: [
        'https://firebase.google.com/docs/projects/dev-workflows/overview-environments',
      ],
    ),
    (context, report) {
      final projects = context.project.json('.firebaserc')?['projects'];
      if (projects is! Map) return report.notApplicable('No .firebaserc');
      if (projects.values.toSet().length < 2) {
        report.add(
          '.firebaserc lists one project',
          path: '.firebaserc',
          key: 'single',
        );
      }
    },
  ),
];

String _verbs(AllowStatement s) => s.operations.join(', ');

String _target(AllowStatement s) => s.coversEverything
    ? 'everything'
    : s.path.replaceFirst(
        RegExp(r'^/(databases/\{\w+\}/documents|b/\{\w+\}/o)'),
        '',
      );
