/// iOS and macOS checks.
library;

import 'dart:io';

import 'package:path/path.dart' as p;

import '../core/model.dart';
import '../core/project.dart';
import '../core/rule.dart';
import '../parsers/plist.dart';

const _module = AuditModule.platform;
const _category = AuditCategory.platform;
const _ios = AuditPlatform.ios;
const _macos = AuditPlatform.macos;

/// Native API names that make iOS require a usage description.
final usageApis = <String, RegExp>{
  'NSCameraUsageDescription': RegExp(
    r'AVCaptureDevice(?:Input)?\b|UIImagePickerControllerSourceTypeCamera|sourceType\s*=\s*\.camera',
  ),
  'NSMicrophoneUsageDescription': RegExp(
    r'AVMediaTypeAudio|requestRecordPermission|AVAudioRecorder\b|for:\s*\.audio\b',
  ),
  'NSPhotoLibraryUsageDescription': RegExp(
    r'PHPhotoLibrary\s*(?:\.|\s)\s*requestAuthorization|PHAsset\s*(?:\.|\s)\s*fetch',
  ),
  'NSLocationWhenInUseUsageDescription': RegExp(
    r'requestWhenInUseAuthorization',
  ),
  'NSContactsUsageDescription': RegExp(r'\bCNContactStore\b'),
  'NSFaceIDUsageDescription': RegExp(r'\bLAContext\b'),
  'NSUserTrackingUsageDescription': RegExp(r'requestTrackingAuthorization'),
  'NSBluetoothAlwaysUsageDescription': RegExp(r'\bCBCentralManager\b'),
  'NSSpeechRecognitionUsageDescription': RegExp(r'\bSFSpeechRecognizer\b'),
  'NSMotionUsageDescription': RegExp(
    r'\bCMMotionActivityManager\b|\bCMPedometer\b',
  ),
  'NSCalendarsFullAccessUsageDescription': RegExp(r'requestFullAccessToEvents'),
  'NSHealthShareUsageDescription': RegExp(r'\bHKHealthStore\b'),
};

/// Plugins that compile these APIs only when you opt in, so their source says
/// nothing about your app.
const _conditional = {'permission_handler_apple'};

/// Usage descriptions the plugins for [platform] need, with the plugins.
Map<String, Set<String>> requiredUsageDescriptions(
  Project project,
  AuditPlatform platform,
) {
  final out = <String, Set<String>>{};
  for (final plugin in project.plugins(platform) ?? const <ResolvedPackage>[]) {
    if (_conditional.contains(plugin.name)) continue;
    for (final folder in [platform.name, 'darwin']) {
      final dir = Directory(p.join(plugin.root, folder));
      if (!dir.existsSync()) continue;
      for (final file in dir.listSync(recursive: true, followLinks: false)) {
        if (file is! File ||
            !RegExp(r'\.(swift|m|mm)$').hasMatch(file.path) ||
            RegExp(
              r'[/\\](Tests?|RunnerTests|example)[/\\]',
            ).hasMatch(file.path)) {
          continue;
        }
        final text = Project.readBounded(file.path);
        if (text == null) continue;
        usageApis.forEach((key, re) {
          if (re.hasMatch(text)) {
            out.putIfAbsent(key, () => {}).add(plugin.name);
          }
        });
      }
    }
  }
  return out;
}

/// Build settings of one Xcode configuration.
class XcodeConfiguration {
  /// Creates a record.
  const XcodeConfiguration(this.name, this.settings, this.line);

  /// `Debug`, `Release`, `Profile` or a flavour.
  final String name;

  /// Raw settings.
  final Map<String, String> settings;

  /// First line.
  final int line;
}

/// Reads build configurations from a `project.pbxproj` file.
List<XcodeConfiguration> parseXcodeConfigurations(String text) {
  const marker = 'isa = XCBuildConfiguration;';
  final result = <XcodeConfiguration>[];
  var line = 1, scanned = 0;
  // Each configuration is cut out first, which keeps the work linear.
  for (var at = text.indexOf(marker); at >= 0;) {
    final next = text.indexOf(marker, at + marker.length);
    final chunk = text.substring(at, next < 0 ? text.length : next);
    line += '\n'.allMatches(text.substring(scanned, at)).length;
    scanned = at;
    final name = RegExp(
      r'^[ \t]*name = "?([^";\n]+)"?;',
      multiLine: true,
    ).firstMatch(chunk);
    if (name != null) {
      result.add(
        XcodeConfiguration(name[1]!, {
          for (final s in RegExp(
            r'^[ \t]*"?([A-Z_]+)"?[ \t]*=[ \t]*"?([^";\n]*)"?;',
            multiLine: true,
          ).allMatches(chunk.substring(0, name.start)))
            s[1]!: s[2]!,
        }, line),
      );
    }
    at = next;
  }
  return result;
}

const _pbx = 'ios/Runner.xcodeproj/project.pbxproj';

/// iOS and macOS rules.
final appleRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-001',
      title: 'App Transport Security switched off',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.high,
      platform: _ios,
      why:
          'NSAllowsArbitraryLoads permits unencrypted traffic to any host, and '
          'App Review can ask you to justify it.',
      fix:
          'Remove it. For one legacy host, use an NSExceptionDomains entry '
          'instead.',
      falsePositives: 'Apps that must open arbitrary user-supplied URLs.',
      references: [
        'https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity',
      ],
    ),
    (context, report) {
      final plist = context.project.iosPlist;
      if (plist == null) return report.skip('No ios/Runner/Info.plist');
      final ats = plist['NSAppTransportSecurity'];
      if (ats is! Map<String, Object?>) return;
      if (ats['NSAllowsArbitraryLoads'] == true) {
        report.add(
          'NSAllowsArbitraryLoads is on',
          path: Project.iosPlistPath,
          line: plist.line('NSAllowsArbitraryLoads'),
          key: 'arbitrary',
        );
      }
      if (ats['NSExceptionDomains'] case final Map<String, Object?> domains) {
        domains.forEach((host, value) {
          if (value is Map &&
              value['NSExceptionAllowsInsecureHTTPLoads'] == true &&
              host != 'localhost') {
            report.add(
              'HTTP is allowed for $host',
              path: Project.iosPlistPath,
              line: plist.line(host),
              key: host,
              severity: Severity.low,
            );
          }
        });
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-002',
      title: 'Usage description missing for a plugin',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      confidence: Confidence.medium,
      platform: _ios,
      why:
          'iOS ends the app the moment it touches a protected resource '
          'without a usage description, and App Store Connect rejects uploads '
          '(ITMS-90683) even if your Dart code never calls that feature. The '
          'audit reads the native source of your plugins to find out.',
      fix:
          'Add the key to ios/Runner/Info.plist with a sentence that says why '
          'your app needs it.',
      falsePositives:
          'Plugins that switch features off at compile time. '
          'permission_handler works that way and is skipped.',
      references: [
        'https://developer.apple.com/documentation/uikit/requesting-access-to-protected-resources',
      ],
    ),
    (context, report) {
      final project = context.project;
      final plist = project.iosPlist;
      if (plist == null) return report.skip('No ios/Runner/Info.plist');
      if (!project.pluginsReadable(_ios)) {
        return report.skip('Run "flutter pub get" first');
      }
      requiredUsageDescriptions(project, _ios).forEach((key, plugins) {
        if (plist[key] != null) return;
        // The older calendar key still counts.
        if (key == 'NSCalendarsFullAccessUsageDescription' &&
            plist['NSCalendarsUsageDescription'] != null) {
          return;
        }
        // Face ID falls back to the passcode instead of crashing.
        final soft = key == 'NSFaceIDUsageDescription';
        report.add(
          '$key is missing, needed by ${(plugins.toList()..sort()).join(', ')}',
          path: Project.iosPlistPath,
          key: key,
          severity: soft ? Severity.medium : Severity.high,
        );
      });
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-003',
      title: 'Usage description is empty or a placeholder',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      platform: _ios,
      why:
          'App Review rejects vague purpose strings (guideline 5.1.1), and an '
          'empty one counts as missing.',
      fix: 'Say what the app does with the data, from the user\'s view.',
      references: [
        'https://developer.apple.com/app-store/review/guidelines/#data-collection-and-storage',
      ],
    ),
    (context, report) {
      final plist = context.project.iosPlist;
      if (plist == null) return report.skip('No ios/Runner/Info.plist');
      for (final e in plist.values.entries) {
        if (!e.key.endsWith('UsageDescription')) continue;
        final text = '${e.value ?? ''}'.trim();
        if (text.startsWith(r'$(')) continue;
        final placeholder = RegExp(
          r'^(todo|test|lorem|your |description|permission|camera|location|photos?|microphone|n/?a|\.+|-+)\b.{0,12}$',
          caseSensitive: false,
        ).hasMatch(text);
        if (text.isEmpty || placeholder) {
          report.add(
            '${e.key} is ${text.isEmpty ? 'empty' : 'a placeholder: "$text"'}',
            path: Project.iosPlistPath,
            line: plist.line(e.key),
            key: e.key,
          );
        } else if (text.length < 15) {
          report.add(
            '${e.key} is very short: "$text"',
            path: Project.iosPlistPath,
            line: plist.line(e.key),
            key: e.key,
            severity: Severity.low,
            confidence: Confidence.medium,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-004',
      title: 'Placeholder bundle identifier',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      platform: _ios,
      why: 'com.example identifiers cannot be registered with Apple.',
      fix: 'Set PRODUCT_BUNDLE_IDENTIFIER in Xcode to an ID you own.',
      references: [
        'https://docs.flutter.dev/deployment/ios#register-a-bundle-id',
      ],
    ),
    (context, report) {
      final text = context.project.read(_pbx);
      if (text == null) return report.skip('No readable Xcode project');
      for (final c in parseXcodeConfigurations(text)) {
        final id = c.settings['PRODUCT_BUNDLE_IDENTIFIER'];
        if (id != null &&
            id.startsWith('com.example') &&
            !id.endsWith('Tests') &&
            !c.name.startsWith('Debug')) {
          report.add(
            '${c.name} uses "$id"',
            path: _pbx,
            line: c.line,
            key: c.name,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-005',
      title: 'iOS deployment targets disagree',
      module: _module,
      category: _category,
      severity: Severity.medium,
      platform: _ios,
      why:
          'If the Podfile and the Xcode project ask for different iOS '
          'versions, pods may use APIs that older devices do not have.',
      fix: 'Use the same version in ios/Podfile and in the Runner project.',
      references: ['https://docs.flutter.dev/reference/supported-platforms'],
    ),
    (context, report) {
      final text = context.project.read(_pbx);
      if (text == null) return report.skip('No readable Xcode project');
      final targets = {
        for (final c in parseXcodeConfigurations(text))
          if (c.settings['IPHONEOS_DEPLOYMENT_TARGET'] case final String v)
            double.tryParse(v),
      }.nonNulls.toSet();
      final podfile = RegExp(
        r'''^[ \t]*platform\s+:ios\s*,\s*["']([\d.]+)["']''',
        multiLine: true,
      ).firstMatch(context.project.read('ios/Podfile') ?? '');
      final pod = double.tryParse(podfile?[1] ?? '');
      if (pod == null) return report.notApplicable('No version in a Podfile');
      final lowest = targets.isEmpty
          ? null
          : targets.reduce((a, b) => a < b ? a : b);
      if (lowest != null && pod > lowest) {
        report.add(
          'The Podfile needs iOS $pod, but the Xcode project allows iOS $lowest',
          path: 'ios/Podfile',
          key: 'mismatch',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-006',
      title: 'Privacy manifest missing or incomplete',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.medium,
      confidence: Confidence.medium,
      platform: _ios,
      why:
          'Since 1 May 2024 App Store Connect refuses apps whose own code uses '
          '"required reason" APIs, such as UserDefaults, without declaring '
          'why. Plugins bring their own manifests.',
      fix:
          'Add ios/Runner/PrivacyInfo.xcprivacy in Xcode and list each API '
          'category with a reason.',
      falsePositives: 'Code behind a build flag that never ships.',
      references: [
        'https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api',
      ],
    ),
    (context, report) {
      const apis = {
        'NSPrivacyAccessedAPICategoryUserDefaults': r'\b(?:NS)?UserDefaults\b',
        'NSPrivacyAccessedAPICategorySystemBootTime':
            r'\bsystemUptime\b|\bmach_absolute_time\b',
        'NSPrivacyAccessedAPICategoryDiskSpace':
            r'\bvolumeAvailableCapacity|\bsystemFreeSize\b|NSFileSystemFreeSize',
        'NSPrivacyAccessedAPICategoryFileTimestamp':
            r'\b(?:contentModificationDateKey|creationDateKey|fileModificationDate|fileCreationDate|NSFileCreationDate|NSFileModificationDate)\b|\[\s*\.(?:creationDate|modificationDate)\s*\]',
        'NSPrivacyAccessedAPICategoryActiveKeyboards': r'\bactiveInputModes\b',
      };
      final project = context.project;
      final used = <String, String>{};
      for (final path in project.where(
        RegExp(r'^ios/(?!RunnerTests|Pods|Flutter/).*\.(swift|m|mm)$'),
      )) {
        final text = project.read(path) ?? '';
        apis.forEach((category, re) {
          if (RegExp(re).hasMatch(text)) used.putIfAbsent(category, () => path);
        });
      }
      final manifest = project
          .where(RegExp(r'^ios/.*PrivacyInfo\.xcprivacy$'))
          .firstOrNull;
      if (manifest == null) {
        if (used.isEmpty) {
          return report.manual(
            'No privacy manifest. Your own native code does not appear to '
            'need one; Xcode\'s privacy report shows the final answer',
          );
        }
        used.forEach((category, path) {
          report.add(
            'Native code uses ${category.split('Category').last}, but there '
            'is no privacy manifest',
            path: path,
            key: category,
          );
        });
        return;
      }
      final plist = Plist.parse(project.read(manifest) ?? '');
      final declared = {
        if (plist['NSPrivacyAccessedAPITypes'] case final List<Object?> list)
          for (final e in list)
            if (e is Map) e['NSPrivacyAccessedAPIType'],
      };
      used.forEach((category, path) {
        if (declared.contains(category)) return;
        report.add(
          'Native code uses ${category.split('Category').last}, which the '
          'privacy manifest does not declare',
          path: manifest,
          key: category,
        );
      });
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-007',
      title: 'Risky iOS entitlement',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.high,
      platform: _ios,
      why:
          'get-task-allow lets other processes attach to the app. App Store '
          'builds with it are rejected.',
      fix: 'Remove it. Xcode adds it to development builds by itself.',
      references: [
        'https://developer.apple.com/documentation/bundleresources/entitlements',
      ],
    ),
    (context, report) {
      final files = context.project
          .where(RegExp(r'^ios/.*\.entitlements$'))
          .toList();
      if (files.isEmpty) return report.notApplicable('No entitlements file');
      for (final path in files) {
        final text = context.project.read(path);
        if (text == null) continue;
        final plist = Plist.parse(text);
        if (plist['get-task-allow'] == true) {
          report.add(
            'get-task-allow is on',
            path: path,
            line: plist.line('get-task-allow'),
            key: 'get-task-allow',
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-008',
      title: 'Version is fixed in Info.plist',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.low,
      platform: _ios,
      why:
          'The version in pubspec.yaml is ignored, so the next upload fails '
          'with a duplicate build number.',
      fix: r'Use $(FLUTTER_BUILD_NAME) and $(FLUTTER_BUILD_NUMBER).',
      references: [
        'https://docs.flutter.dev/deployment/ios#update-the-apps-build-and-version-numbers',
      ],
    ),
    (context, report) {
      final plist = context.project.iosPlist;
      if (plist == null) return report.skip('No ios/Runner/Info.plist');
      for (final key in const [
        'CFBundleShortVersionString',
        'CFBundleVersion',
      ]) {
        final value = plist[key];
        if (value is String && RegExp(r'^\d').hasMatch(value)) {
          report.add(
            '$key is fixed at $value',
            path: Project.iosPlistPath,
            line: plist.line(key),
            key: key,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-009',
      title: 'Export compliance is not declared',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.info,
      platform: _ios,
      why:
          'Without ITSAppUsesNonExemptEncryption, App Store Connect asks the '
          'encryption question for every build before TestFlight can start.',
      fix:
          'If you only use HTTPS and system encryption, set '
          'ITSAppUsesNonExemptEncryption to false in Info.plist.',
      references: [
        'https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations',
      ],
    ),
    (context, report) {
      final plist = context.project.iosPlist;
      if (plist == null) return report.skip('No ios/Runner/Info.plist');
      if (plist['ITSAppUsesNonExemptEncryption'] == null) {
        report.add(
          'ITSAppUsesNonExemptEncryption is not set',
          path: Project.iosPlistPath,
          key: 'encryption',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-IOS-010',
      title: 'App documents are visible to the user\'s computer',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.low,
      platform: _ios,
      why:
          'UIFileSharingEnabled exposes the Documents folder, where Flutter '
          'apps often keep databases.',
      fix:
          'Remove it, or keep private files in the application support '
          'directory.',
      falsePositives: 'Apps that share documents on purpose.',
      references: [
        'https://developer.apple.com/documentation/bundleresources/information-property-list/uifilesharingenabled',
      ],
    ),
    (context, report) {
      final plist = context.project.iosPlist;
      if (plist == null) return report.skip('No ios/Runner/Info.plist');
      if (plist['UIFileSharingEnabled'] == true) {
        report.add(
          'UIFileSharingEnabled is on',
          path: Project.iosPlistPath,
          line: plist.line('UIFileSharingEnabled'),
          key: 'sharing',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-MAC-001',
      title: 'macOS release build cannot use the network',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.high,
      confidence: Confidence.medium,
      platform: _macos,
      why:
          'The sandbox blocks outgoing connections unless the app has the '
          'network.client entitlement. New Flutter projects do not add it.',
      fix:
          'Add com.apple.security.network.client to Release.entitlements and '
          'DebugProfile.entitlements.',
      references: [
        'https://docs.flutter.dev/platform-integration/macos/building#setting-up-entitlements',
      ],
    ),
    (context, report) {
      final project = context.project;
      const path = 'macos/Runner/Release.entitlements';
      final text = project.read(path);
      if (text == null) return report.skip('No Release.entitlements');
      final plist = Plist.parse(text);
      if (plist['com.apple.security.app-sandbox'] != true ||
          plist['com.apple.security.network.client'] == true) {
        return;
      }
      final uses = project
          .section('dependencies')
          .keys
          .where(
            (d) => RegExp(
              r'^(http|dio|firebase_core|supabase_flutter|web_socket_channel|graphql_flutter|cached_network_image|webview_flutter|socket_io_client|chopper|retrofit)$',
            ).hasMatch(d),
          );
      if (uses.isEmpty) return;
      report.add(
        'The app uses ${uses.join(', ')} without the network.client '
        'entitlement',
        path: path,
        key: 'network',
      );
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-MAC-002',
      title: 'macOS hardening switched off',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.medium,
      platform: _macos,
      why:
          'The Mac App Store requires the sandbox. The other entitlements '
          'weaken protection against injected code.',
      fix: 'Turn the sandbox on and remove exceptions you do not need.',
      falsePositives:
          'Apps distributed outside the Mac App Store that need full disk or '
          'process access.',
      references: [
        'https://developer.apple.com/documentation/security/app-sandbox',
      ],
    ),
    (context, report) {
      const path = 'macos/Runner/Release.entitlements';
      final text = context.project.read(path);
      if (text == null) return report.skip('No Release.entitlements');
      final plist = Plist.parse(text);
      if (plist['com.apple.security.app-sandbox'] != true) {
        report.add('The app sandbox is off', path: path, key: 'sandbox');
      }
      for (final key in const [
        'com.apple.security.cs.disable-library-validation',
        'com.apple.security.cs.allow-dyld-environment-variables',
        'com.apple.security.cs.allow-unsigned-executable-memory',
        'com.apple.security.get-task-allow',
      ]) {
        if (plist[key] == true) {
          report.add(
            '${key.split('.').last} is on in release builds',
            path: path,
            line: plist.line(key),
            key: key,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-MAC-003',
      title: 'Placeholder macOS app information',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.medium,
      platform: _macos,
      why:
          'com.example shows up in the About window and cannot be notarised '
          'under your team.',
      fix: 'Edit macos/Runner/Configs/AppInfo.xcconfig.',
      references: ['https://docs.flutter.dev/deployment/macos'],
    ),
    (context, report) {
      const path = 'macos/Runner/Configs/AppInfo.xcconfig';
      final text = context.project.read(path);
      if (text == null) return report.skip('No AppInfo.xcconfig');
      for (final (i, line) in text.split('\n').indexed) {
        final m = RegExp(
          r'^\s*(PRODUCT_\w+)\s*=.*com\.example',
        ).firstMatch(line);
        if (m != null) {
          report.add(
            '${m[1]} still says com.example',
            path: path,
            line: i + 1,
            key: m[1],
          );
        }
      }
    },
  ),
];
