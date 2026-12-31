/// The checklist of things local files can never prove.
library;

import '../core/model.dart';
import '../core/policy.dart';
import '../core/project.dart';

/// Manual checks that apply to [project].
List<ManualCheck> manualChecksFor(
  Project project,
  Set<AuditPlatform> platforms,
) {
  final deps = project.section('dependencies').keys;
  final firebase = deps.any(
    (d) => d.startsWith('firebase_') || d.startsWith('cloud_f'),
  );
  return [
    if (firebase) ...[
      const ManualCheck(
        'Deployed Firebase rules match the rules in this repository',
        'The audit reads local files only. The live rules may be different.',
        url: 'https://firebase.google.com/docs/rules/manage-deploy',
      ),
      const ManualCheck(
        'App Check is enforced for every Firebase product you use',
        'Adding the SDK does nothing until enforcement is on in the console.',
        url: 'https://firebase.google.com/docs/app-check',
      ),
      const ManualCheck(
        'Firebase API keys are restricted, and unused sign-in providers are off',
        'Both live in the Google Cloud and Firebase consoles.',
        url: 'https://firebase.google.com/docs/projects/api-keys',
      ),
    ],
    if (platforms.contains(AuditPlatform.android)) ...[
      const ManualCheck(
        'Permissions in the final merged manifest',
        'Native libraries (AARs) can add permissions that only appear after a '
            'release build. Check the merged manifest or the App bundle explorer.',
        url: 'https://developer.android.com/build/manage-manifests',
      ),
      const ManualCheck(
        'Play Console declarations: Data safety, permissions, content rating',
        'These forms live in Play Console and must match what the app does.',
        url:
            'https://support.google.com/googleplay/android-developer/answer/10787469',
      ),
      const ManualCheck(
        'Native libraries support 16 KB memory pages',
        'This depends on compiled .so files, which exist only after a build.',
        url: 'https://developer.android.com/guide/practices/page-sizes',
      ),
      const ManualCheck(
        'The app bundle is signed with your upload key',
        'The key and its passwords are, correctly, not in this repository.',
        url: 'https://docs.flutter.dev/deployment/android#sign-the-app',
      ),
    ],
    if (platforms.contains(AuditPlatform.ios)) ...[
      const ManualCheck(
        'The archive is built with an Xcode and SDK that App Store Connect accepts',
        'Since 28 April 2026 uploads need Xcode 26 and the iOS 26 SDK or later.',
        url: Policy.appleSdkSource,
      ),
      const ManualCheck(
        'Signing, provisioning profiles and capabilities',
        'Xcode and the Apple Developer portal decide these at archive time.',
        url: 'https://docs.flutter.dev/deployment/ios',
      ),
      const ManualCheck(
        'App Privacy answers in App Store Connect',
        'They must match the data your app and its SDKs collect.',
        url: 'https://developer.apple.com/app-store/app-privacy-details/',
      ),
    ],
    if (platforms.contains(AuditPlatform.web))
      const ManualCheck(
        'Security headers on the web host',
        'Content-Security-Policy, HSTS and similar headers come from the '
            'server, not from the project.',
        url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP',
      ),
    if (platforms.contains(AuditPlatform.macos) ||
        platforms.contains(AuditPlatform.windows))
      const ManualCheck(
        'Desktop builds are code-signed (and notarised on macOS)',
        'Signing happens after the build with certificates kept elsewhere.',
        url: 'https://docs.flutter.dev/deployment/macos',
      ),
    const ManualCheck(
      'The release build runs on a real device',
      'Static checks cannot see crashes that only happen in release mode.',
      url: 'https://docs.flutter.dev/testing/build-modes#release',
    ),
  ];
}
