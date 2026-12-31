/// Release identity checks that apply to every platform.
library;

import 'package:pub_semver/pub_semver.dart';

import '../core/model.dart';
import '../core/project.dart';
import '../core/rule.dart';

const _module = AuditModule.releaseReadiness;
const _category = AuditCategory.release;

/// SHA-256 of the launcher icons that `flutter create` generates, from
/// flutter_template_images 5.0.0.
const templateIcons = {
  '6a7c8f0d703e3682108f9662f813302236240d3f8f638bb391e32bfb96055fef',
  'c7c0c0189145e4e32a401c61c9bdc615754b0264e7afae24e834bb81049eaf81',
  'e14aa40904929bf313fded22cf7e7ffcbf1d1aac4263b5ef1be8bfce650397aa',
  '4d470bf22d5c17d84edc5f82516d1ba8a1c09559cd761cefb792f86d9f52b540',
  '3c34e1f298d0c9ea3455d46db6b7759c8211a49e9ec6e44b635fc5c87dfb4180',
  '7770183009e914112de7d8ef1d235a6a30c5834424858e0d2f8253f6b8d31926',
  '7ab2525f4b86b65d3e4c70358a17e5a1aaf6f437f99cbcc046dad73d59bb9015',
  'c098d3fc85cacff98b8e69811b48e9f0d852fcee278132d794411d978869cbf8',
  '6232e5815af17e25e0268b2fec7aea9e068cc92ec709e9605c2b31df4ff2a313',
};

/// Release rules.
final releaseRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-REL-001',
      title: 'App version is missing or incomplete',
      module: _module,
      category: _category,
      severity: Severity.medium,
      why:
          'Both stores need a version name and a build number that rises with '
          'every upload. Flutter reads them from pubspec.yaml.',
      fix: 'Use the form "version: 1.4.2+37".',
      references: [
        'https://docs.flutter.dev/deployment/android#update-the-apps-version-number',
      ],
    ),
    (context, report) {
      final project = context.project;
      if (!project.isApp) return report.notApplicable('Not an app');
      final version = project.pubspecNode['version']?.toString();
      final line = project.pubspecLine('version');
      if (version == null) {
        report.add(
          'pubspec.yaml has no version',
          path: 'pubspec.yaml',
          key: 'missing',
        );
        return;
      }
      try {
        final parsed = Version.parse(version);
        if (parsed.build.isEmpty) {
          report.add(
            'Version $version has no build number',
            path: 'pubspec.yaml',
            line: line,
            key: 'build',
            severity: Severity.low,
          );
        }
      } on FormatException {
        report.add(
          '"$version" is not a valid version',
          path: 'pubspec.yaml',
          line: line,
          key: 'invalid',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-REL-002',
      title: 'Default launcher icon',
      module: _module,
      category: _category,
      severity: Severity.high,
      why:
          'The app still has the Flutter template icon. App Review treats '
          'that as an unfinished app, and users cannot recognise it.',
      fix: 'Replace the icons, for example with flutter_launcher_icons.',
      references: [
        'https://docs.flutter.dev/deployment/android#add-a-launcher-icon',
        'https://docs.flutter.dev/deployment/ios#add-an-app-icon',
      ],
    ),
    (context, report) {
      final project = context.project;
      if (!project.isApp) return report.notApplicable('Not an app');
      const icons = {
        AuditPlatform.android:
            'android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png',
        AuditPlatform.ios:
            'ios/Runner/Assets.xcassets/AppIcon.appiconset/Icon-App-1024x1024@1x.png',
        AuditPlatform.macos:
            'macos/Runner/Assets.xcassets/AppIcon.appiconset/app_icon_1024.png',
        AuditPlatform.windows: 'windows/runner/resources/app_icon.ico',
        AuditPlatform.web: 'web/favicon.png',
      };
      final wanted = context.platforms ?? context.config.platforms;
      for (final e in icons.entries) {
        if (wanted != null && !wanted.contains(e.key)) continue;
        // An adaptive icon replaces the PNG on every current Android version.
        if (e.key == AuditPlatform.android &&
            project
                .where(
                  RegExp(r'^android/app/src/main/res/mipmap-anydpi[\w-]*/'),
                )
                .isNotEmpty) {
          continue;
        }
        if (templateIcons.contains(project.hash(e.value))) {
          report.add(
            '${e.key.label} still uses the Flutter template icon',
            path: e.value,
            key: e.key.name,
            severity: e.key == AuditPlatform.web ? Severity.low : Severity.high,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-REL-003',
      title: 'App could be published to pub.dev by accident',
      module: _module,
      category: _category,
      severity: Severity.low,
      why:
          'Without "publish_to: none", one mistyped command uploads your '
          'source to pub.dev, where versions cannot be deleted.',
      fix: 'Add "publish_to: none" to pubspec.yaml.',
      references: ['https://dart.dev/tools/pub/pubspec#publish_to'],
    ),
    (context, report) {
      if (!context.project.isApp) return report.notApplicable('Not an app');
      if (context.project.pubspecNode['publish_to'] == null) {
        report.add(
          'pubspec.yaml has no "publish_to: none"',
          path: 'pubspec.yaml',
          key: 'publish_to',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-REL-004',
      title: 'App name shown to users looks like a package name',
      module: _module,
      category: _category,
      severity: Severity.low,
      confidence: Confidence.medium,
      why: 'The label under the icon is still the Dart package name.',
      fix:
          'Set android:label in AndroidManifest.xml and CFBundleDisplayName '
          'in Info.plist.',
      falsePositives: 'Apps whose real name is one lower-case word.',
      references: [
        'https://docs.flutter.dev/deployment/android#review-the-app-manifest',
      ],
    ),
    (context, report) {
      final project = context.project;
      if (!project.isApp) return report.notApplicable('Not an app');
      final label = project.manifest?.application('label');
      if (label == project.name && label!.contains('_')) {
        report.add(
          'android:label is "$label"',
          path: Project.manifestPath,
          line: project.manifest!.lineOf('label'),
          key: 'android',
        );
      }
      final display = project.iosPlist?['CFBundleDisplayName'];
      if (display is String &&
          display.contains('_') &&
          !display.startsWith(r'$')) {
        report.add(
          'CFBundleDisplayName is "$display"',
          path: Project.iosPlistPath,
          line: project.iosPlist!.line('CFBundleDisplayName'),
          key: 'ios',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-CFG-002',
      title: 'Expired or unused suppression',
      module: _module,
      category: AuditCategory.configuration,
      severity: Severity.low,
      why:
          'Suppressions are decisions with a shelf life. An expired one no '
          'longer hides anything, and this finding reminds you to decide '
          'again.',
      fix: 'Fix the original finding, or renew the entry with a new date.',
    ),
    (context, report) {
      if (context.config.ignore.isEmpty) {
        return report.notApplicable('No suppressions');
      }
      for (final entry in context.config.ignore) {
        if (entry.expiredAt(context.now)) {
          report.add(
            'The suppression for ${entry.rule} expired on '
            '${entry.expires!.toIso8601String().substring(0, 10)}',
            path: 'flutter_guard.yaml',
            line: entry.line,
            key: '${entry.rule} ${entry.path}',
          );
        }
      }
    },
  ),
];
