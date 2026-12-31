/// A tolerant reader for the block structure of Gradle build files.
///
/// Handles Groovy (`build.gradle`) and Kotlin (`build.gradle.kts`). It reads
/// literal values only and never evaluates the script.
library;

/// A `name { ... }` block.
class GradleBlock {
  /// Creates a block.
  GradleBlock(this.name, this.header, this.line);

  /// Normalised name. `getByName("release")` becomes `release`.
  final String name;

  /// The text before the brace.
  final String header;

  /// Line of the opening brace.
  final int line;

  /// Nested blocks.
  final children = <GradleBlock>[];

  /// Statements directly inside this block, with their line numbers.
  final statements = <(String, int)>[];

  /// All blocks matching [path], starting below this block.
  Iterable<GradleBlock> find(List<String> path) sync* {
    if (path.isEmpty) {
      yield this;
      return;
    }
    for (final child in children) {
      if (child.name == path.first) yield* child.find(path.sublist(1));
    }
  }

  /// This block and every block below it.
  Iterable<GradleBlock> get all sync* {
    yield this;
    for (final c in children) {
      yield* c.all;
    }
  }

  /// The last value assigned to any of [names] in this block.
  GradleValue? value(List<String> names) {
    GradleValue? found;
    for (final (text, line) in statements) {
      for (final name in names) {
        final m = RegExp(
          '^(?:this\\.)?${RegExp.escape(name)}(?:\\s*=\\s*|\\s*\\(\\s*|\\s+)(.+?)\\s*;?\\s*\$',
        ).firstMatch(text);
        if (m == null) continue;
        var raw = m[1]!.trim();
        if (text.startsWith(RegExp('(?:this\\.)?$name\\s*\\(')) &&
            raw.endsWith(')')) {
          raw = raw.substring(0, raw.length - 1).trim();
        }
        found = GradleValue(raw, line);
      }
    }
    return found;
  }
}

/// A raw value in a Gradle file.
class GradleValue {
  /// Creates a value.
  const GradleValue(this.raw, this.line);

  /// Source text of the value.
  final String raw;

  /// Line number.
  final int line;

  /// The value as an integer literal, if it is one.
  int? get asInt => int.tryParse(raw);

  /// The value as a plain string literal, if it is one.
  String? get asString {
    final m = RegExp(r'''^(["'])([^"'$]*)\1$''').firstMatch(raw);
    return m?[2];
  }

  /// The value as a boolean literal, if it is one.
  bool? get asBool => bool.tryParse(raw);
}

/// Blanks everything from [open] to [close], keeping line numbers. Unlike a
/// lazy regular expression this stays linear when [close] never comes.
String blankBetween(String text, String open, String close) {
  final out = StringBuffer();
  var from = 0;
  while (true) {
    final start = text.indexOf(open, from);
    final end = start < 0 ? -1 : text.indexOf(close, start + open.length);
    if (end < 0) break;
    out
      ..write(text.substring(from, start))
      ..write(
        '\n' *
            '\n'.allMatches(text.substring(start, end + close.length)).length,
      );
    from = end + close.length;
  }
  out.write(text.substring(from));
  return out.toString();
}

/// Removes comments while keeping line numbers intact.
String stripCStyleComments(String text) {
  final out = StringBuffer();
  var i = 0;
  String? quote;
  while (i < text.length) {
    final c = text[i];
    if (quote != null) {
      out.write(c);
      if (c == r'\' && i + 1 < text.length) {
        out.write(text[++i]);
      } else if (c == quote || c == '\n') {
        quote = null;
      }
      i++;
    } else if (c == '"' || c == "'") {
      quote = c;
      out.write(c);
      i++;
    } else if (text.startsWith('//', i)) {
      while (i < text.length && text[i] != '\n') {
        i++;
      }
    } else if (text.startsWith('/*', i)) {
      final end = text.indexOf('*/', i + 2);
      final stop = end < 0 ? text.length : end + 2;
      out.write('\n' * '\n'.allMatches(text.substring(i, stop)).length);
      i = stop;
    } else {
      out.write(c);
      i++;
    }
  }
  return out.toString();
}

/// Parses a Gradle file into a root block.
GradleBlock parseGradle(String source) {
  final text = stripCStyleComments(source);
  final root = GradleBlock('', '', 1);
  final stack = [root];
  final buffer = StringBuffer();
  var line = 1;
  var startLine = 1;
  String? quote;
  var parens = 0;

  void flush() {
    final s = buffer.toString().trim();
    if (s.isNotEmpty) stack.last.statements.add((s, startLine));
    buffer.clear();
  }

  for (var i = 0; i < text.length; i++) {
    final c = text[i];
    if (buffer.isEmpty) startLine = line;
    if (quote != null) {
      buffer.write(c);
      if (c == r'\' && i + 1 < text.length) {
        buffer.write(text[++i]);
      } else if (c == quote || c == '\n') {
        quote = null;
      }
      if (c == '\n') line++;
      continue;
    }
    switch (c) {
      case '"' || "'":
        quote = c;
        buffer.write(c);
      case '(':
        parens++;
        buffer.write(c);
      case ')':
        if (parens > 0) parens--;
        buffer.write(c);
      case '{':
        final header = buffer.toString().trim();
        buffer.clear();
        final block = GradleBlock(_name(header), header, line);
        stack.last.children.add(block);
        // Bound the depth so hostile input cannot exhaust the stack later.
        if (stack.length < 200) stack.add(block);
        parens = 0;
      case '}':
        flush();
        if (stack.length > 1) stack.removeLast();
        parens = 0;
      case ';':
        flush();
      case '\n':
        if (parens == 0) {
          flush();
        } else {
          buffer.write(' ');
        }
        line++;
      default:
        buffer.write(c);
    }
  }
  flush();
  return root;
}

String _name(String header) {
  final quoted = RegExp(
    r'''(?:getByName|named|create|maybeCreate|register)\s*\(?\s*["']([\w-]+)["']''',
  ).firstMatch(header);
  if (quoted != null) return quoted[1]!;
  final delegated = RegExp(
    r'^val\s+(\w+)\s+by\s+(?:creating|getting)',
  ).firstMatch(header);
  if (delegated != null) return delegated[1]!;
  final plain = RegExp(r'^([\w.]+)').firstMatch(header);
  return plain?[1] ?? header;
}
