/// Reader for XML property lists (`Info.plist`, entitlements, privacy
/// manifests).
library;

import 'package:xml/xml.dart';

/// A parsed property list whose root is a dictionary.
class Plist {
  Plist._(this.values, this._lines);

  /// Parses [text]. Throws [FormatException] for binary or malformed files.
  factory Plist.parse(String text) {
    if (text.startsWith('bplist')) {
      throw const FormatException('binary property list');
    }
    final XmlDocument doc;
    try {
      doc = XmlDocument.parse(text);
    } on XmlException catch (e) {
      throw FormatException('invalid XML: ${e.message}');
    }
    final root = doc.rootElement.childElements.firstOrNull;
    if (doc.rootElement.name.local != 'plist' || root?.name.local != 'dict') {
      throw const FormatException('not a dictionary property list');
    }
    final lines = <String, int>{};
    final all = text.split('\n');
    for (var i = 0; i < all.length; i++) {
      final m = RegExp(r'<key>\s*([^<]+?)\s*</key>').firstMatch(all[i]);
      if (m != null) lines.putIfAbsent(m[1]!, () => i + 1);
    }
    return Plist._(_dict(root!, 0), lines);
  }

  /// Root dictionary.
  final Map<String, Object?> values;
  final Map<String, int> _lines;

  /// Value of [key].
  Object? operator [](String key) => values[key];

  /// First line on which [key] appears.
  int? line(String key) => _lines[key];

  static Map<String, Object?> _dict(XmlElement e, int depth) {
    final out = <String, Object?>{};
    String? key;
    for (final child in e.childElements) {
      if (child.name.local == 'key') {
        key = child.innerText.trim();
      } else if (key != null) {
        out[key] = _value(child, depth + 1);
        key = null;
      }
    }
    return out;
  }

  static Object? _value(XmlElement e, int depth) {
    if (depth > 60) return null;
    return switch (e.name.local) {
      'dict' => _dict(e, depth),
      'array' => [for (final c in e.childElements) _value(c, depth + 1)],
      'true' => true,
      'false' => false,
      'integer' => int.tryParse(e.innerText.trim()),
      'real' => double.tryParse(e.innerText.trim()),
      _ => e.innerText,
    };
  }
}
