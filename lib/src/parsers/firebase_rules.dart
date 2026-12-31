/// Reader for Firestore and Cloud Storage security rules.
///
/// Extracts every `allow` statement together with its full path, and resolves
/// simple helper functions. It does not evaluate conditions.
library;

import 'gradle.dart' show stripCStyleComments;

/// One `allow` statement.
class AllowStatement {
  /// Creates an allow statement.
  const AllowStatement(this.path, this.operations, this.condition, this.line);

  /// Full match path below the service root.
  final String path;

  /// Operations such as `read`, `write` or `create`.
  final Set<String> operations;

  /// Condition with helper functions inlined and whitespace normalised.
  /// An omitted condition is `true`.
  final String condition;

  /// Line number.
  final int line;

  /// Whether the statement grants any read access.
  bool get reads => operations.any(const {'read', 'get', 'list'}.contains);

  /// Whether the statement grants any write access.
  bool get writes =>
      operations.any(const {'write', 'create', 'update', 'delete'}.contains);

  /// Whether every document in the database or bucket is matched.
  bool get coversEverything => RegExp(
    r'^/(?:databases/\{\w+\}/documents|b/\{\w+\}/o)?/?\{\w+=\*\*\}$',
  ).hasMatch(path);

  /// Whether anyone may perform the operations.
  bool get isPublic => _bare == 'true';

  /// Whether the only requirement is being signed in.
  bool get isAnySignedIn => const {
    'request.auth!=null',
    'request.auth.uid!=null',
    'null!=request.auth',
    'request.auth!=null&&request.auth.uid!=null',
  }.contains(_bare);

  /// The expiry date when the only condition is a time limit, as in the
  /// Firebase console's test mode.
  DateTime? get testModeExpiry {
    final m = RegExp(
      r'^request\.time<timestamp\.date\((\d+),(\d+),(\d+)\)$',
    ).firstMatch(_bare);
    if (m == null) return null;
    return DateTime.utc(int.parse(m[1]!), int.parse(m[2]!), int.parse(m[3]!));
  }

  String get _bare {
    var c = condition.replaceAll(RegExp(r'\s+'), '');
    while (c.startsWith('(') && c.endsWith(')') && _wraps(c)) {
      c = c.substring(1, c.length - 1);
    }
    return c;
  }

  static bool _wraps(String c) {
    var depth = 0;
    for (var i = 0; i < c.length; i++) {
      if (c[i] == '(') depth++;
      if (c[i] == ')') depth--;
      if (depth == 0) return i == c.length - 1;
    }
    return false;
  }
}

/// Parses a rules file.
List<AllowStatement> parseFirebaseRules(String source) {
  final text = stripCStyleComments(source);
  final functions = <String, String>{
    for (final m in RegExp(
      r'function\s+(\w+)\s*\(\s*\)\s*\{\s*return\s+([^;}]{1,5000});?\s*\}',
    ).allMatches(text))
      m[1]!: m[2]!.trim(),
  };

  String inline(String condition) {
    var out = condition;
    for (var i = 0; i < 5; i++) {
      final next = out.replaceAllMapped(
        RegExp(r'\b(\w+)\s*\(\s*\)'),
        (m) => functions.containsKey(m[1]) ? '(${functions[m[1]]})' : m[0]!,
      );
      if (next == out || next.length > 5000) break;
      out = next;
    }
    return out;
  }

  final result = <AllowStatement>[];
  // One entry per open brace: the match path it adds, or null.
  final scopes = <String?>[];
  final token = RegExp(
    r'match\s+(/[^\s]*(?:\s*=\s*\*\*\})?)\s*\{'
    r'|allow\s+([\w\s,]{1,120}?)\s*(?::\s*if\s+([^;]{0,1200}?)\s*)?;'
    r'|\{|\}',
  );
  for (final m in token.allMatches(text)) {
    if (m[1] != null) {
      scopes.add(m[1]);
    } else if (m[2] != null) {
      result.add(
        AllowStatement(
          scopes.nonNulls.join(),
          m[2]!.split(',').map((s) => s.trim()).toSet(),
          inline(m[3] ?? 'true'),
          '\n'.allMatches(text.substring(0, m.start)).length + 1,
        ),
      );
    } else if (m[0] == '{') {
      scopes.add(null);
    } else if (scopes.isNotEmpty) {
      scopes.removeLast();
    }
  }
  return result;
}
