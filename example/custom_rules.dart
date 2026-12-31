/// Your own executable with a rule written in Dart.
///
/// Put this in a tool package that depends on flutter_production_guard and run
/// `dart run custom_rules.dart audit --path ../my_app`.
library;

import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';

final _noDirectHttp = Rule(
  const RuleInfo(
    id: 'ACME-001',
    title: 'package:http used outside the API layer',
    module: AuditModule.custom,
    category: AuditCategory.codeQuality,
    severity: Severity.medium,
    why: 'Requests outside lib/api skip our retry and sign-in handling.',
    fix: 'Call ApiClient instead.',
  ),
  (context, report) {
    for (final path in context.project.libDart) {
      if (path.startsWith('lib/api/')) continue;
      final source = context.project.dart(path);
      if (source == null) continue;
      for (final string in source.strings) {
        if (string.text.startsWith('package:http/')) {
          report.add(
            'Imports package:http directly',
            path: path,
            line: source.lineAt(string.start),
          );
        }
      }
    }
  },
);

Future<void> main(List<String> arguments) async {
  exitCode = await runFlutterGuard(
    arguments,
    environment: CliEnvironment(extraRules: [_noDirectHttp]),
  );
}
