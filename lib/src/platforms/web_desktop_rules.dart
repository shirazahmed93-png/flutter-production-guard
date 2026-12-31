/// Web, Windows and Linux checks.
library;

import '../core/model.dart';
import '../core/rule.dart';
import '../parsers/gradle.dart' show blankBetween;
import '../security/code_rules.dart' show isLocalOrIdentifierHost;

const _module = AuditModule.platform;

/// Web, Windows and Linux rules.
final webDesktopRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-WEB-001',
      title: 'Default web app metadata',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.low,
      platform: AuditPlatform.web,
      why:
          '"A new Flutter project." is what search engines, link previews and '
          'the install prompt show.',
      fix: 'Edit the description in web/index.html and web/manifest.json.',
      references: ['https://docs.flutter.dev/deployment/web'],
    ),
    (context, report) {
      for (final path in const ['web/index.html', 'web/manifest.json']) {
        final lines = context.project.read(path)?.split('\n') ?? const [];
        final i = lines.indexWhere((l) => l.contains('A new Flutter project'));
        if (i >= 0) {
          report.add(
            'The description is still "A new Flutter project."',
            path: path,
            line: i + 1,
            key: 'description',
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-WEB-002',
      title: 'Insecure or unverified script in index.html',
      module: _module,
      category: AuditCategory.security,
      severity: Severity.high,
      platform: AuditPlatform.web,
      why:
          'A script from another host runs with full access to your page. '
          'Over HTTP anyone on the network can replace it. Without an '
          'integrity hash, so can whoever controls that host.',
      fix:
          'Use https:// and add integrity and crossorigin attributes, or '
          'host the file yourself.',
      falsePositives:
          'Scripts that change by design, such as Google Maps or payment '
          'SDKs, cannot use an integrity hash and are not reported.',
      references: [
        'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity',
      ],
    ),
    (context, report) {
      const path = 'web/index.html';
      final html = context.project.read(path);
      if (html == null) return report.skip('web/index.html is not text');
      final text = blankBetween(html, '<!--', '-->');
      for (final m in RegExp(
        r'''<script\b[^>]{0,500}\bsrc\s*=\s*["']((?:https?:)?//([^/"']{1,255})[^"']{0,2000})["'][^>]{0,500}>''',
        caseSensitive: false,
      ).allMatches(text)) {
        final url = m[1]!, host = m[2]!;
        final line = '\n'.allMatches(text.substring(0, m.start)).length + 1;
        if (url.startsWith('http://')) {
          if (isLocalOrIdentifierHost(host)) continue;
          report.add(
            'A script is loaded from $host over HTTP',
            path: path,
            line: line,
            key: '$host http',
          );
        } else if (!m[0]!.contains('integrity') &&
            !RegExp(
              r'(^|\.)(googleapis\.com|google\.com|gstatic\.com|googletagmanager\.com|stripe\.com|razorpay\.com|paypal\.com|facebook\.net|cloudflareinsights\.com|recaptcha\.net)$',
            ).hasMatch(host)) {
          report.add(
            'A script from $host has no integrity hash',
            path: path,
            line: line,
            key: '$host integrity',
            severity: Severity.low,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-WIN-001',
      title: 'Placeholder Windows file information',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.medium,
      platform: AuditPlatform.windows,
      why:
          'Windows shows this in file properties, in the UAC prompt and in '
          'SmartScreen warnings.',
      fix: 'Set CompanyName and LegalCopyright in windows/runner/Runner.rc.',
      references: [
        'https://docs.flutter.dev/platform-integration/windows/building',
      ],
    ),
    (context, report) {
      const path = 'windows/runner/Runner.rc';
      final text = context.project.read(path);
      if (text == null) return report.skip('No readable Runner.rc');
      for (final (i, line) in text.split('\n').indexed) {
        final m = RegExp(r'VALUE\s+"(\w+)".*com\.example').firstMatch(line);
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
  Rule(
    const RuleInfo(
      id: 'FPG-LIN-001',
      title: 'Placeholder Linux application ID',
      module: _module,
      category: AuditCategory.release,
      severity: Severity.medium,
      platform: AuditPlatform.linux,
      why:
          'The desktop uses the ID to match windows, icons and .desktop '
          'files, and Flathub and Snap require a real one.',
      fix: 'Set APPLICATION_ID in linux/CMakeLists.txt.',
      references: ['https://docs.flutter.dev/deployment/linux'],
    ),
    (context, report) {
      const path = 'linux/CMakeLists.txt';
      for (final (i, line)
          in (context.project.read(path) ?? '').split('\n').indexed) {
        if (RegExp(r'^\s*set\(APPLICATION_ID\s+"com\.example').hasMatch(line)) {
          report.add(
            'APPLICATION_ID still starts with com.example',
            path: path,
            line: i + 1,
            key: 'id',
          );
        }
      }
    },
  ),
];
