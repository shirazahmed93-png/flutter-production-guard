import 'dart:io';

import 'package:flutter_production_guard/flutter_production_guard.dart';

Future<void> main(List<String> arguments) async {
  final code = await runFlutterGuard(arguments);
  await Future.wait([stdout.flush(), stderr.flush()]);
  exit(code);
}
