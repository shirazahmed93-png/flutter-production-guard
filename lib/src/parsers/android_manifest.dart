/// Reader for `AndroidManifest.xml`.
library;

import 'package:xml/xml.dart';

const _android = 'http://schemas.android.com/apk/res/android';
const _tools = 'http://schemas.android.com/tools';

/// A `<uses-permission>` entry.
class ManifestPermission {
  /// Creates a permission entry.
  const ManifestPermission(this.name, this.line, this.maxSdk, this.removed);

  /// Full permission name.
  final String name;

  /// Line number, if known.
  final int? line;

  /// `android:maxSdkVersion`.
  final int? maxSdk;

  /// Whether the entry removes a permission added by a library.
  final bool removed;

  /// Name without the `android.permission.` prefix.
  String get shortName => name.replaceFirst('android.permission.', '');
}

/// An activity, service, receiver or provider.
class ManifestComponent {
  /// Creates a component.
  const ManifestComponent({
    required this.kind,
    required this.name,
    required this.exported,
    required this.hasFilter,
    required this.actions,
    required this.isLauncher,
    required this.permission,
    required this.line,
  });

  /// Element name.
  final String kind;

  /// `android:name`.
  final String name;

  /// `android:exported`, or null when it is not set.
  final bool? exported;

  /// Whether an intent filter is declared.
  final bool hasFilter;

  /// Intent actions the component listens for.
  final Set<String> actions;

  /// Whether this is the launcher activity.
  final bool isLauncher;

  /// Whether a permission guards the component.
  final bool permission;

  /// Line number, if known.
  final int? line;
}

/// A parsed manifest.
class AndroidManifest {
  AndroidManifest._(this._doc, this._source);

  /// Parses [text]. Throws [FormatException] when it is malformed.
  factory AndroidManifest.parse(String text) {
    try {
      final doc = XmlDocument.parse(text);
      if (doc.rootElement.name.local != 'manifest') {
        throw const FormatException('root element is not <manifest>');
      }
      return AndroidManifest._(doc, text);
    } on XmlException catch (e) {
      throw FormatException('invalid XML: ${e.message}');
    }
  }

  final XmlDocument _doc;
  final String _source;

  int? _line(String needle) {
    final at = _source.indexOf(needle);
    return at < 0 ? null : '\n'.allMatches(_source.substring(0, at)).length + 1;
  }

  static String? _attr(XmlElement? e, String name, [String ns = _android]) {
    for (final a in e?.attributes ?? const <XmlAttribute>[]) {
      if (a.name.local == name && a.name.namespaceUri == ns) return a.value;
    }
    return null;
  }

  XmlElement? get _application =>
      _doc.rootElement.findElements('application').firstOrNull;

  /// Legacy `package` attribute.
  String? get package => _doc.rootElement.getAttribute('package');

  /// An attribute of `<application>`.
  String? application(String attribute) => _attr(_application, attribute);

  /// Line of an attribute anywhere in the file.
  int? lineOf(String attribute) => _line('android:$attribute');

  /// Every permission entry.
  late final List<ManifestPermission> permissions = [
    for (final name in const ['uses-permission', 'uses-permission-sdk-23'])
      for (final e in _doc.rootElement.findElements(name))
        if (_attr(e, 'name') case final String value)
          ManifestPermission(
            value,
            _line('"$value"'),
            int.tryParse(_attr(e, 'maxSdkVersion') ?? ''),
            _attr(e, 'node', _tools) == 'remove',
          ),
  ];

  /// Every component.
  late final List<ManifestComponent> components = [
    for (final kind in const [
      'activity',
      'activity-alias',
      'service',
      'receiver',
      'provider',
    ])
      for (final e in _application?.findElements(kind) ?? const <XmlElement>[])
        ManifestComponent(
          kind: kind,
          name: _attr(e, 'name') ?? '',
          exported: bool.tryParse(_attr(e, 'exported') ?? ''),
          hasFilter: e.findElements('intent-filter').isNotEmpty,
          actions: {
            for (final a in e.findAllElements('action')) ?_attr(a, 'name'),
          },
          isLauncher: e
              .findAllElements('category')
              .any((c) => (_attr(c, 'name') ?? '').endsWith('.LAUNCHER')),
          permission:
              _attr(e, 'permission') != null ||
              _attr(e, 'readPermission') != null,
          line: _line('"${_attr(e, 'name')}"'),
        ),
  ];

  /// Value of a `<meta-data>` entry under `<application>`.
  String? metaData(String name) {
    for (final e in _application?.findElements('meta-data') ?? <XmlElement>[]) {
      if (_attr(e, 'name') == name) return _attr(e, 'value');
    }
    return null;
  }
}
