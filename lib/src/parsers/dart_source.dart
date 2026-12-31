/// A small lexer that separates Dart code from comments and string text.
///
/// It lets rules match identifiers without tripping over comments or prose in
/// strings. It is deliberately not a parser: rules that use it are heuristics.
library;

/// A string literal in a Dart file.
class DartString {
  /// Creates a string literal record.
  const DartString(this.text, this.start, this.end, this.interpolated);

  /// Raw text between the quotes.
  final String text;

  /// Offset of the opening quote (or the `r` prefix).
  final int start;

  /// Offset just after the closing quote.
  final int end;

  /// Whether the literal contains an interpolation.
  final bool interpolated;
}

/// A lexed Dart file.
class DartSource {
  DartSource._(this.text, this.code, this.strings, this.comments);

  /// Lexes [text].
  factory DartSource(String text) => _Lexer(text).run();

  /// Original text.
  final String text;

  /// Same length as [text], with comments and string text blanked out.
  /// Interpolated expressions are kept, because they are code.
  final String code;

  /// Every string literal, in order of its closing quote.
  final List<DartString> strings;

  /// Same length as [text], with everything except comments blanked out.
  final String comments;

  late final List<int> _lineStarts = [
    0,
    for (var i = 0; i < text.length; i++)
      if (text.codeUnitAt(i) == 0x0A) i + 1,
  ];

  /// 1-based line number of [offset].
  int lineAt(int offset) {
    var low = 0, high = _lineStarts.length - 1;
    while (low < high) {
      final mid = (low + high + 1) >> 1;
      if (_lineStarts[mid] <= offset) {
        low = mid;
      } else {
        high = mid - 1;
      }
    }
    return low + 1;
  }

  /// The end offset (exclusive) of the bracket pair opening at [open], or null
  /// when it is unbalanced.
  int? closing(int open) => _pairs[open];

  /// End offset of the innermost `{ }` block around [offset].
  int? enclosingBlockEnd(int offset) {
    int? best;
    _pairs.forEach((start, end) {
      if (start < offset && offset < end && code[start] == '{') {
        if (best == null || end < best!) best = end;
      }
    });
    return best;
  }

  /// Opening offset to closing offset (exclusive), found in one pass.
  late final Map<int, int> _pairs = () {
    final pairs = <int, int>{};
    final stack = <int>[];
    for (var i = 0; i < code.length; i++) {
      switch (code.codeUnitAt(i)) {
        case 0x28 || 0x5B || 0x7B: // ( [ {
          stack.add(i);
        case 0x29 || 0x5D || 0x7D: // ) ] }
          if (stack.isNotEmpty) pairs[stack.removeLast()] = i + 1;
      }
    }
    return pairs;
  }();
}

class _Lexer {
  _Lexer(this.src)
    : code = src.split(''),
      comments = List.filled(src.length, ' ');

  final String src;
  final List<String> code;
  final List<String> comments;
  final strings = <DartString>[];
  int i = 0;
  int _depth = 0;

  /// Deeper interpolation than this is treated as text, so that a hostile
  /// file cannot overflow the stack.
  static const _maxDepth = 60;

  DartSource run() {
    _code(nested: false);
    for (var k = 0; k < src.length; k++) {
      if (src[k] == '\n') comments[k] = '\n';
    }
    return DartSource._(src, code.join(), strings, comments.join());
  }

  bool _at(String s) => src.startsWith(s, i);

  void _blank(int from, int to) {
    for (var k = from; k < to; k++) {
      if (src[k] != '\n') code[k] = ' ';
    }
  }

  void _comment(int from, int to) {
    _blank(from, to);
    for (var k = from; k < to; k++) {
      comments[k] = src[k];
    }
  }

  // Consumes code. When [nested], stops after the brace closing `${`.
  void _code({required bool nested}) {
    var depth = 0;
    while (i < src.length) {
      final c = src[i];
      if (c == '/' && _at('//')) {
        final start = i;
        final end = src.indexOf('\n', i);
        i = end < 0 ? src.length : end;
        _comment(start, i);
      } else if (c == '/' && _at('/*')) {
        final start = i;
        var level = 0;
        do {
          if (_at('/*')) {
            level++;
            i += 2;
          } else if (_at('*/')) {
            level--;
            i += 2;
          } else {
            i++;
          }
        } while (level > 0 && i < src.length);
        if (i > src.length) i = src.length;
        _comment(start, i);
      } else if (c == "'" || c == '"') {
        _string(raw: i > 0 && src[i - 1] == 'r' && !_word(i - 2));
      } else {
        if (c == '{') depth++;
        if (c == '}') {
          if (nested && depth == 0) {
            i++;
            return;
          }
          depth--;
        }
        i++;
      }
    }
  }

  bool _word(int at) => at >= 0 && RegExp(r'[\w$]').hasMatch(src[at]);

  void _string({required bool raw}) {
    final start = raw ? i - 1 : i;
    final quote = src[i];
    final triple = _at(quote * 3);
    final close = triple ? quote * 3 : quote;
    i += close.length;
    final textStart = i;
    var interpolated = false;
    while (i < src.length) {
      if (_at(close)) break;
      final c = src[i];
      if (!triple && c == '\n') break; // Unterminated: recover at line end.
      if (!raw && c == r'\') {
        final end = i + 2 > src.length ? src.length : i + 2;
        _blank(i, end);
        i = end;
      } else if (!raw && c == r'$' && i + 1 < src.length) {
        if (src[i + 1] == '{' && _depth < _maxDepth) {
          interpolated = true;
          i += 2;
          _depth++;
          _code(nested: true);
          _depth--;
        } else if (RegExp('[A-Za-z_]').hasMatch(src[i + 1])) {
          interpolated = true;
          i++;
          while (i < src.length && RegExp(r'\w').hasMatch(src[i])) {
            i++;
          }
        } else {
          _blank(i, i + 1);
          i++;
        }
      } else {
        _blank(i, i + 1);
        i++;
      }
    }
    final textEnd = i > src.length ? src.length : i;
    if (_at(close)) i += close.length;
    strings.add(
      DartString(src.substring(textStart, textEnd), start, i, interpolated),
    );
  }
}
