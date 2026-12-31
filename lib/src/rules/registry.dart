/// The list of built-in rules.
library;

import '../core/rule.dart';
import '../dependencies/dependency_rules.dart';
import '../firebase/firebase_rules.dart';
import '../platforms/android_rules.dart';
import '../platforms/apple_rules.dart';
import '../platforms/web_desktop_rules.dart';
import '../quality/quality_rules.dart';
import '../release/release_rules.dart';
import '../security/code_rules.dart';
import '../security/secret_rules.dart';

/// Every built-in rule.
final List<Rule> builtInRules = List.unmodifiable([
  ...secretRules,
  ...codeSecurityRules,
  ...firebaseRules,
  ...dependencyRules,
  ...androidRules,
  ...appleRules,
  ...webDesktopRules,
  ...qualityRules,
  ...releaseRules,
]);
