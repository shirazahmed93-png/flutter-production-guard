import 'dart:io';

import 'package:path/path.dart' as p;

import 'support.dart';

/// Copies a fixture project, filling in synthetic credentials.
Directory fixture(String name) {
  final source = Directory(p.join('fixtures', name));
  return writeFiles({
    for (final f in source.listSync(recursive: true).whereType<File>())
      p.posix
          .joinAll(p.split(p.relative(f.path, from: source.path)))
          .replaceAll('.env.template', '.env'): f
          .readAsStringSync()
          .replaceAll('{{STRIPE}}', Fake.stripe)
          .replaceAll('{{GOOGLE}}', Fake.google)
          .replaceAll('{{GENERIC}}', Fake.generic),
  });
}
