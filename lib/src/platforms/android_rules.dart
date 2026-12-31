/// Android checks.
library;

import '../core/model.dart';
import '../core/policy.dart';
import '../core/project.dart';
import '../core/rule.dart';
import '../parsers/android_manifest.dart';
import '../parsers/gradle.dart';

const _module = AuditModule.platform;
const _category = AuditCategory.platform;
const _android = AuditPlatform.android;

/// Where a permission in the final app comes from.
class PermissionSource {
  /// Creates a record.
  const PermissionSource(this.permission, this.plugin, [this.path]);

  /// The permission.
  final ManifestPermission permission;

  /// Plugin that adds it, or null for the app's own manifest.
  final String? plugin;

  /// The app manifest that declares it.
  final String? path;
}

/// Permissions of the app and all its plugins, honouring `tools:node="remove"`.
/// Permissions that native libraries (AARs) add are not visible here.
List<PermissionSource> effectivePermissions(Project project) {
  final app = [
    for (final m in project.releaseManifests.entries)
      for (final p in m.value.permissions) (p, m.key),
  ];
  final removed = {
    for (final (p, _) in app)
      if (p.removed) p.name,
  };
  final declared = {
    for (final (p, _) in app)
      if (!p.removed) p.name,
  };
  final out = [
    for (final (p, path) in app)
      if (!p.removed) PermissionSource(p, null, path),
  ];
  for (final plugin in project.plugins(_android) ?? const <ResolvedPackage>[]) {
    final text = Project.readBounded(
      '${plugin.root}/android/src/main/AndroidManifest.xml',
    );
    if (text == null) continue;
    final AndroidManifest manifest;
    try {
      manifest = AndroidManifest.parse(text);
    } on FormatException {
      continue;
    }
    for (final p in manifest.permissions) {
      if (removed.contains(p.name) || !declared.add(p.name)) continue;
      out.add(PermissionSource(p, plugin.name));
    }
  }
  return out;
}

bool _isPlaceholderId(String id) =>
    id.startsWith('com.example.') || id == 'com.example';

GradleBlock? _defaultConfig(Project p) =>
    p.gradle?.find(const ['android', 'defaultConfig']).firstOrNull;

/// A number set in Gradle, following `flutter.xSdkVersion` to the local SDK.
(int?, GradleValue?) _sdkLevel(Project project, List<String> names) {
  final value = _defaultConfig(project)?.value(names);
  if (value == null) return (null, null);
  final raw = value.raw.replaceAll('.toInt()', '').trim();
  int? resolve(String s) =>
      int.tryParse(s) ??
      switch (RegExp(r'^flutter\.(\w+)$').firstMatch(s)) {
        null => null,
        final m => project.flutterGradleDefaults[m[1]!],
      };
  // maxOf(36, flutter.targetSdkVersion) is at least its largest known part.
  final max = RegExp(
    r'^(?:maxOf|Math\.max|max)\s*\(([\w\s.,]+)\)$',
  ).firstMatch(raw);
  if (max != null) {
    final known = [
      for (final part in max[1]!.split(',')) resolve(part.trim()),
    ].nonNulls;
    return (
      known.isEmpty ? null : known.reduce((a, b) => a > b ? a : b),
      value,
    );
  }
  return (resolve(raw), value);
}

/// Android rules.
final androidRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-AND-001',
      title: 'Release build is debuggable',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.critical,
      platform: _android,
      why:
          'Anyone with a cable can attach a debugger, read memory and run '
          'code as your app. Google Play rejects debuggable uploads.',
      fix: 'Remove android:debuggable and isDebuggable from release settings.',
      references: [
        'https://developer.android.com/privacy-and-security/risks/android-debuggable',
      ],
    ),
    (context, report) {
      context.project.releaseManifests.forEach((path, manifest) {
        if (manifest.application('debuggable') != 'true') return;
        report.add(
          'android:debuggable="true" in a manifest used for release',
          path: path,
          line: manifest.lineOf('debuggable'),
          key: 'manifest',
        );
      });
      final release = context.project.gradle?.find(const [
        'android',
        'buildTypes',
        'release',
      ]);
      for (final block in release ?? const <GradleBlock>[]) {
        final value = block.value(const ['isDebuggable', 'debuggable']);
        if (value?.asBool == true) {
          report.add(
            'The release build type sets ${value!.raw == 'true' ? 'debuggable to true' : value.raw}',
            path: context.project.gradlePath,
            line: value.line,
            key: 'gradle',
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-002',
      title: 'Cleartext network traffic allowed',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.high,
      platform: _android,
      why:
          'Android blocks plain HTTP by default. Switching that off for the '
          'whole app also switches it off for every SDK inside it.',
      fix:
          'Remove usesCleartextTraffic. If one legacy host needs HTTP, allow '
          'only that host in a network security config.',
      falsePositives: 'Apps that talk to devices on the local network.',
      references: [
        'https://developer.android.com/privacy-and-security/security-config',
        'https://developer.android.com/privacy-and-security/risks/cleartext-communications',
      ],
    ),
    (context, report) {
      final project = context.project;
      if (project.manifest == null) return report.skip('No main manifest');
      for (final entry in project.releaseManifests.entries) {
        _cleartext(project, entry.key, entry.value, report);
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-003',
      title: 'User-installed certificates are trusted',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.high,
      platform: _android,
      why:
          'Trusting user certificates lets anyone who can install one on the '
          'device intercept HTTPS.',
      fix: 'Move <certificates src="user"/> into <debug-overrides>.',
      references: [
        'https://developer.android.com/privacy-and-security/security-config#TrustingDebugCa',
      ],
    ),
    (context, report) {
      final manifest = context.project.manifest;
      if (manifest == null) return report.skip('No main manifest');
      final config = _networkConfig(context.project, manifest);
      if (config == null) {
        return report.notApplicable('No network security config');
      }
      final (path, text) = config;
      final release = blankBetween(
        blankBetween(text, '<!--', '-->'),
        '<debug-overrides',
        '</debug-overrides>',
      );
      if (RegExp(
        r'<certificates[^>]{0,300}src\s*=\s*"user"',
      ).hasMatch(release)) {
        report.add(
          'User certificates are trusted in release builds',
          path: path,
          line: _line(text, 'src="user"'),
          key: 'user',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-004',
      title: 'Target API level is too low for Google Play',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      platform: _android,
      why:
          'Play Console refuses new apps and updates below the current '
          'minimum. The date and level are built into the tool with their '
          'source.',
      fix:
          'Set targetSdk to flutter.targetSdkVersion and upgrade Flutter, or '
          'set the level directly and test the behaviour changes.',
      falsePositives:
          'Wear OS, Android TV and Automotive apps have lower minimums. Apps '
          'that are not on Google Play have none.',
      references: [Policy.playTargetSdkSource],
    ),
    (context, report) {
      final required = Policy.playTargetSdk(context.now);
      final (level, value) = _sdkLevel(context.project, const [
        'targetSdk',
        'targetSdkVersion',
      ]);
      if (level == null) {
        return report.manual(
          value == null
              ? 'targetSdk is not set in the app Gradle file'
              : 'targetSdk is "${value.raw}", which cannot be resolved from '
                    'local files',
        );
      }
      if (level < required) {
        report.add(
          'targetSdk is $level. Google Play requires $required for new apps '
          'and updates',
          path: context.project.gradlePath,
          line: value?.line,
          key: 'target',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-005',
      title: 'Release build is signed with the debug key',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      platform: _android,
      why:
          'New Flutter projects sign release builds with the debug key so '
          'that "flutter run --release" works. Google Play rejects them.',
      fix:
          'Create an upload key, put its details in android/key.properties '
          '(not in git) and add a release signing config.',
      falsePositives: 'Builds that are signed later by a CI service.',
      references: ['https://docs.flutter.dev/deployment/android#sign-the-app'],
    ),
    (context, report) {
      final gradle = context.project.gradle;
      if (gradle == null) return report.skip('No app Gradle file');
      final release = gradle.find(const [
        'android',
        'buildTypes',
        'release',
      ]).toList();
      GradleValue? signing;
      for (final block in release) {
        for (final b in block.all) {
          signing = b.value(const ['signingConfig']) ?? signing;
        }
      }
      if (signing == null) {
        // A flavour or a later script may set it.
        final anywhere = gradle.all.any(
          (b) => b.name != 'debug' && b.value(const ['signingConfig']) != null,
        );
        if (anywhere) return;
        return report.manual(
          'The release build type has no signingConfig. Confirm that the '
          'bundle is signed elsewhere',
        );
      }
      if (RegExp('''(\\bdebug\\b|["']debug["'])''').hasMatch(signing.raw)) {
        // `if (keystoreExists) release else debug` is a sound pattern.
        final fallback = RegExp(r'\brelease\b').hasMatch(signing.raw);
        if (fallback) return;
        final mixed = release.any(
          (r) => r.all.any(
            (b) => b.statements.any(
              (s) => RegExp('signingConfig.*(release|upload)').hasMatch(s.$1),
            ),
          ),
        );
        if (mixed) return;
        report.add(
          'The release build type uses the debug signing config',
          path: context.project.gradlePath,
          line: signing.line,
          key: 'debug-signing',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-006',
      title: 'Signing password written in the Gradle file',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.critical,
      platform: _android,
      why:
          'Build files are always committed, so the password is as public as '
          'the repository.',
      fix:
          'Load the values from android/key.properties or environment '
          'variables, then change the password.',
      references: ['https://docs.flutter.dev/deployment/android#sign-the-app'],
    ),
    (context, report) {
      final gradle = context.project.gradle;
      if (gradle == null) return report.skip('No app Gradle file');
      for (final configs in gradle.find(const ['android', 'signingConfigs'])) {
        for (final config in configs.children) {
          if (config.name == 'debug') continue;
          for (final name in const ['storePassword', 'keyPassword']) {
            final value = config.value([name]);
            final literal = value?.asString;
            if (literal == null || literal.isEmpty || literal == 'android') {
              continue;
            }
            report.add(
              '$name is a literal value in signing config "${config.name}"',
              path: context.project.gradlePath,
              line: value!.line,
              key: '${config.name} $name',
            );
          }
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-007',
      title: 'Permission that Google Play restricts',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      platform: _android,
      why:
          'These permissions need a declaration in Play Console, or are '
          'limited to certain kinds of app. A missing declaration blocks the '
          'release. Plugins can add them without you noticing, so the audit '
          'reads plugin manifests too.',
      fix:
          'If you do not need it, remove it, including from plugins with '
          '<uses-permission android:name="..." tools:node="remove"/>. '
          'Otherwise complete the declaration.',
      falsePositives: 'Apps whose core feature needs it and is declared.',
      references: [Policy.permissionSource],
    ),
    (context, report) {
      if (context.project.manifest == null) {
        return report.skip('No main manifest');
      }
      for (final s in effectivePermissions(context.project)) {
        final reason = Policy.restrictedPermissions[s.permission.shortName];
        if (reason == null) continue;
        report.add(
          '${s.permission.shortName}'
          '${s.plugin == null ? '' : ' (added by the plugin ${s.plugin})'}: '
          '$reason',
          path: s.path ?? Project.manifestPath,
          line: s.plugin == null ? s.permission.line : null,
          key: s.permission.shortName,
          // In your own manifest it is a decision; from a plugin it is news.
          severity: s.plugin == null ? Severity.medium : Severity.high,
        );
      }
      if (!context.project.pluginsReadable(_android)) {
        // Without findings this is a skip, not a pass.
        report.skip('Plugin manifests were not checked: run flutter pub get');
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-008',
      title: 'Plugin adds a sensitive permission',
      module: _module,
      category: _category,
      severity: Severity.low,
      platform: _android,
      why:
          'Users see it on the store page and it has to be covered in the '
          'Data safety form, yet it appears nowhere in your own manifest.',
      fix:
          'If you use the feature, declare the permission yourself so that it '
          'is visible in review. If not, remove it with tools:node="remove".',
      falsePositives: 'Permissions you already know the plugin needs.',
      references: ['https://developer.android.com/build/manage-manifests'],
    ),
    (context, report) {
      if (context.project.manifest == null) {
        return report.skip('No main manifest');
      }
      if (!context.project.pluginsReadable(_android)) {
        return report.skip('Run "flutter pub get" first');
      }
      for (final s in effectivePermissions(context.project)) {
        final name = s.permission.shortName;
        if (s.plugin == null || !Policy.sensitivePermissions.contains(name)) {
          continue;
        }
        final max = s.permission.maxSdk;
        // Storage permissions limited to old versions are the intended use.
        if (name.endsWith('_EXTERNAL_STORAGE') && max != null && max <= 32) {
          continue;
        }
        report.add(
          '$name is added by the plugin ${s.plugin}',
          path: Project.manifestPath,
          key: name,
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-009',
      title: 'INTERNET permission missing in release builds',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      confidence: Confidence.medium,
      platform: _android,
      why:
          'Flutter adds INTERNET to the debug and profile manifests only. The '
          'app works while you develop and then has no network in the store '
          'version.',
      fix:
          'Add <uses-permission android:name="android.permission.INTERNET"/> '
          'to android/app/src/main/AndroidManifest.xml.',
      falsePositives:
          'A native library may add the permission. Known ones, such as the '
          'Firebase SDKs, are taken into account.',
      references: [
        'https://docs.flutter.dev/data-and-backend/networking#platform-notes',
      ],
    ),
    (context, report) {
      final project = context.project;
      if (project.manifest == null) return report.skip('No main manifest');
      final deps = project.section('dependencies').keys.toSet();
      const network = {
        'http',
        'dio',
        'chopper',
        'retrofit',
        'graphql',
        'graphql_flutter',
        'web_socket_channel',
        'socket_io_client',
        'supabase_flutter',
        'cached_network_image',
        'webview_flutter',
        'flutter_inappwebview',
        'grpc',
        'pocketbase',
        'appwrite',
        'mqtt_client',
      };
      final used = deps.intersection(network);
      if (used.isEmpty) return report.notApplicable('No network package');
      if (effectivePermissions(
        project,
      ).any((s) => s.permission.name == 'android.permission.INTERNET')) {
        return;
      }
      final all = {...deps, ...?project.lock?.keys};
      final native = all.any(
        (d) => RegExp(
          r'^(firebase_(?!core_platform)|cloud_f|google_mobile_ads|google_sign_in_android|google_maps_flutter_android|sentry_flutter|video_player_android|just_audio|onesignal|purchases_flutter|facebook|flutter_facebook|stripe_android)',
        ).hasMatch(d),
      );
      if (native) {
        return report.manual(
          'INTERNET is not declared in your manifest. A native SDK probably '
          'adds it, but declare it yourself to be sure',
        );
      }
      if (!project.pluginsReadable(_android)) {
        return report.skip('Run "flutter pub get" first');
      }
      report.add(
        'The app uses ${used.join(', ')}, but only debug builds may use the '
        'network',
        path: Project.manifestPath,
        key: 'internet',
      );
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-010',
      title: 'Placeholder application ID',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      platform: _android,
      why:
          'Google Play rejects com.example IDs, and the ID can never change '
          'after the first upload.',
      fix: 'Choose an ID based on a domain you own.',
      references: [
        'https://developer.android.com/build/configure-app-module#set-application-id',
      ],
    ),
    (context, report) {
      final value = _defaultConfig(
        context.project,
      )?.value(const ['applicationId']);
      final id = value?.asString;
      if (id == null) {
        return report.manual('applicationId is not a plain value');
      }
      if (_isPlaceholderId(id)) {
        report.add(
          'applicationId is "$id"',
          path: context.project.gradlePath,
          line: value!.line,
          key: 'id',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-011',
      title: 'MainActivity package does not match the namespace',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      platform: _android,
      why:
          'Android resolves ".MainActivity" against the namespace. If the '
          'class lives in another package, the app crashes when it starts. '
          'This often happens after renaming an app by hand.',
      fix: 'Make the package line in MainActivity equal to the namespace.',
      references: [
        'https://developer.android.com/build/configure-app-module#set-namespace',
      ],
    ),
    (context, report) {
      final project = context.project;
      final namespace =
          project.gradle
              ?.find(const ['android'])
              .map((b) => b.value(const ['namespace'])?.asString)
              .nonNulls
              .firstOrNull ??
          project.manifest?.package;
      if (namespace == null) return report.manual('No readable namespace');
      final declared = project.manifest?.components.any(
        (c) => c.kind == 'activity' && c.name == '.MainActivity',
      );
      if (declared != true) {
        return report.notApplicable('The manifest uses a full class name');
      }
      final found = <(String, String)>[];
      for (final path in project.where(
        RegExp(r'^android/app/src/main/.*/MainActivity\.(kt|java)$'),
      )) {
        final m = RegExp(
          r'^[ \t]*package[ \t]+([\w.`]+)',
          multiLine: true,
        ).firstMatch(project.read(path) ?? '');
        if (m != null) found.add((path, m[1]!.replaceAll('`', '')));
      }
      if (found.isEmpty || found.any((f) => f.$2 == namespace)) return;
      report.add(
        'MainActivity is in "${found.first.$2}", but the namespace is '
        '"$namespace"',
        path: found.first.$1,
        key: 'package',
      );
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-012',
      title: 'Exported component problem',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.medium,
      platform: _android,
      why:
          'Other apps can start an exported component and send it data. A '
          'component with an intent filter but no android:exported does not '
          'install on Android 12 and later.',
      fix:
          'Set android:exported="false" unless other apps need it. If they '
          'do, protect it with android:permission or validate every input.',
      falsePositives: 'Deep-link and share targets that validate their input.',
      references: [
        'https://developer.android.com/privacy-and-security/risks/android-exported',
      ],
    ),
    (context, report) {
      if (context.project.manifest == null) {
        return report.skip('No main manifest');
      }
      final components = [
        for (final m in context.project.releaseManifests.entries)
          for (final c in m.value.components) (m.key, c),
      ];
      for (final (path, c) in components) {
        final name = c.name.split('.').last;
        if (c.hasFilter && c.exported == null) {
          report.add(
            '<${c.kind}> $name has an intent filter but no android:exported',
            path: path,
            line: c.line,
            key: '${c.name} missing',
            severity: Severity.high,
          );
        } else if (c.exported == true &&
            !c.permission &&
            !c.isLauncher &&
            // The system itself has to reach these.
            !c.actions.any(
              (a) =>
                  a.startsWith('android.appwidget.') ||
                  a == 'android.intent.action.BOOT_COMPLETED' ||
                  a == 'android.intent.action.MY_PACKAGE_REPLACED',
            ) &&
            // Known library entry points that must be exported.
            !RegExp(
              r'^(com\.(superlist|yalantis|linusu|facebook|google|razorpay|ryanheise)|androidx?|io\.flutter|net\.openid)\.',
            ).hasMatch(c.name)) {
          report.add(
            '<${c.kind}> $name is open to every app on the device',
            path: path,
            line: c.line,
            key: '${c.name} exported',
            // Activities are commonly exported for links; the rest are not.
            severity: c.kind.startsWith('activity')
                ? Severity.low
                : Severity.medium,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-013',
      title: 'App data is included in backups',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.low,
      platform: _android,
      why:
          'By default Android backs up shared preferences and databases. '
          'Tokens can be restored on another device, and secure storage can '
          'fail to decrypt after a restore.',
      fix:
          'Set android:allowBackup="false", or list what to leave out in '
          'dataExtractionRules and fullBackupContent.',
      falsePositives: 'Apps that hold nothing private.',
      references: [
        'https://developer.android.com/privacy-and-security/risks/backup-best-practices',
      ],
    ),
    (context, report) {
      final manifest = context.project.manifest;
      if (manifest == null) return report.skip('No main manifest');
      if (manifest.application('allowBackup') == 'false' ||
          manifest.application('dataExtractionRules') != null ||
          manifest.application('fullBackupContent') != null) {
        return;
      }
      report.add(
        'Backup is on and nothing is excluded',
        path: Project.manifestPath,
        key: 'backup',
      );
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-014',
      title: 'Code shrinking switched off for release',
      module: _module,
      category: _category,
      severity: Severity.low,
      platform: _android,
      why:
          'Flutter turns R8 on for release builds. Switching it off makes the '
          'app larger and easier to reverse-engineer.',
      fix: 'Remove the setting and add keep rules for what breaks.',
      references: [
        'https://docs.flutter.dev/deployment/android#shrink-your-code-with-r8',
      ],
    ),
    (context, report) {
      final blocks = context.project.gradle?.find(const [
        'android',
        'buildTypes',
        'release',
      ]);
      if (blocks == null) return report.skip('No app Gradle file');
      for (final b in blocks) {
        final value = b.value(const ['isMinifyEnabled', 'minifyEnabled']);
        if (value?.asBool == false) {
          report.add(
            'Minification is off in the release build type',
            path: context.project.gradlePath,
            line: value!.line,
            key: 'minify',
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-015',
      title: 'Outdated Gradle setup',
      module: _module,
      category: _category,
      severity: Severity.medium,
      platform: _android,
      why:
          'JCenter was shut down for new packages in 2021 and is read-only, '
          'so builds that use it are fragile.',
      fix: 'Replace jcenter() with mavenCentral().',
      references: ['https://developer.android.com/build/jcenter-migration'],
    ),
    (context, report) {
      for (final path in context.project.where(
        RegExp(r'^android/([\w-]+/)?[\w.]+\.gradle(\.kts)?$'),
      )) {
        final text = stripCStyleComments(context.project.read(path) ?? '');
        final at = text.indexOf(RegExp(r'\bjcenter\s*\(\s*\)'));
        if (at >= 0) {
          report.add(
            'jcenter() is still used',
            path: path,
            line: '\n'.allMatches(text.substring(0, at)).length + 1,
            key: 'jcenter',
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-AND-016',
      title: 'Version is fixed in the Gradle file',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.low,
      platform: _android,
      why:
          'The version in pubspec.yaml and --build-number are ignored, so '
          'Android and iOS drift apart and uploads fail with a duplicate '
          'version code.',
      fix: 'Use flutter.versionCode and flutter.versionName.',
      references: [
        'https://docs.flutter.dev/deployment/android#update-the-apps-version-number',
      ],
    ),
    (context, report) {
      final config = _defaultConfig(context.project);
      if (config == null) return report.skip('No app Gradle file');
      for (final name in const ['versionCode', 'versionName']) {
        final value = config.value([name]);
        if (value != null && (value.asInt != null || value.asString != null)) {
          report.add(
            '$name is set to ${value.raw} and ignores pubspec.yaml',
            path: context.project.gradlePath,
            line: value.line,
            key: name,
          );
        }
      }
    },
  ),
];

(String, String)? _networkConfig(Project project, AndroidManifest manifest) {
  final ref = manifest.application('networkSecurityConfig');
  if (ref == null) return null;
  final file = 'res/xml/${ref.split('/').last}.xml';
  for (final path in [
    'android/app/src/main/$file',
    ...project.where(RegExp('^android/app/src/\\w+/${RegExp.escape(file)}\$')),
  ]) {
    final text = project.read(path);
    if (text != null) return (path, text);
  }
  return null;
}

int? _line(String text, String needle) {
  final at = text.indexOf(needle);
  return at < 0 ? null : '\n'.allMatches(text.substring(0, at)).length + 1;
}

void _cleartext(
  Project project,
  String manifestPath,
  AndroidManifest manifest,
  RuleReport report,
) {
  final config = _networkConfig(project, manifest);
  if (config == null &&
      manifest.application('usesCleartextTraffic') == 'true') {
    report.add(
      'android:usesCleartextTraffic="true" allows HTTP to every host',
      path: manifestPath,
      line: manifest.lineOf('usesCleartextTraffic'),
      key: 'manifest',
    );
  }
  if (config == null) return;
  final (path, text) = config;
  if (RegExp(
    r'<base-config[^>]{0,300}cleartextTrafficPermitted\s*=\s*"true"',
  ).hasMatch(text)) {
    report.add(
      'The network security config allows HTTP to every host',
      path: path,
      line: _line(text, '<base-config'),
      key: 'base',
    );
  }
  final domain = RegExp(
    r'<domain-config[^>]{0,300}cleartextTrafficPermitted\s*=\s*"true"[^>]{0,300}>([\s\S]{0,4000}?)</domain-config>',
  );
  for (final m in domain.allMatches(text)) {
    final hosts = [
      for (final d in RegExp(
        r'<domain[^>]*>\s*([^<\s]+)\s*</domain>',
      ).allMatches(m[1]!))
        d[1]!,
    ].where((h) => !RegExp(r'^(localhost|127\.|10\.|192\.168\.)').hasMatch(h));
    if (hosts.isEmpty) continue;
    report.add(
      'HTTP is allowed for ${hosts.join(', ')}',
      path: path,
      line: '\n'.allMatches(text.substring(0, m.start)).length + 1,
      key: hosts.join(','),
      severity: Severity.low,
    );
  }
}
