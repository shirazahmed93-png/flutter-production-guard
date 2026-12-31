/// Project discovery and read-only access to its files.
library;

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:glob/glob.dart';
import 'package:path/path.dart' as p;
import 'package:yaml/yaml.dart';

import '../parsers/android_manifest.dart';
import '../parsers/dart_source.dart';
import '../parsers/gradle.dart';
import '../parsers/plist.dart';
import 'model.dart';
import 'process.dart';

/// Thrown when the target directory cannot be audited.
class ProjectException implements Exception {
  /// Creates an exception.
  const ProjectException(this.message);

  /// Explanation for the user.
  final String message;

  @override
  String toString() => message;
}

/// What kind of Dart package the project is.
enum ProjectKind {
  /// A Flutter application.
  app,

  /// A Flutter plugin.
  plugin,

  /// A Flutter package without platform code.
  package,

  /// A Dart package that does not use Flutter.
  dart,
}

/// How git sees a file.
enum GitState {
  /// Committed or staged.
  tracked,

  /// Neither tracked nor ignored: one `git add .` away from being committed.
  untracked,

  /// Ignored.
  ignored,

  /// Not a git repository, or git is not installed.
  unknown,
}

/// A native plugin or package resolved by pub.
class ResolvedPackage {
  /// Creates a resolved package.
  const ResolvedPackage(this.name, this.root);

  /// Package name.
  final String name;

  /// Absolute directory.
  final String root;
}

/// An entry in `pubspec.lock`.
class LockedPackage {
  /// Creates a lockfile entry.
  const LockedPackage({
    required this.name,
    required this.version,
    required this.source,
    required this.dependency,
    required this.url,
    required this.resolvedRef,
  });

  /// Package name.
  final String name;

  /// Resolved version.
  final String version;

  /// `hosted`, `git`, `path` or `sdk`.
  final String source;

  /// `direct main`, `direct dev`, `transitive` and so on.
  final String dependency;

  /// Hosted URL or git URL.
  final String? url;

  /// Resolved git commit.
  final String? resolvedRef;

  /// Whether it comes from the public pub.dev repository. Packages from
  /// anywhere else are never looked up online.
  bool get isPubDev =>
      source == 'hosted' &&
      (url == 'https://pub.dev' || url == 'https://pub.dartlang.org');

  /// Whether it is listed in `pubspec.yaml`.
  bool get isDirect => dependency.startsWith('direct');
}

/// A Flutter project on disk. Nothing in this class writes to it.
class Project {
  Project._({
    required this.root,
    required this.pubspecNode,
    required this.files,
    required this.oversized,
    required this.excluded,
    required this.git,
  });

  /// Files larger than this are listed but not scanned.
  static const maxFileBytes = 1024 * 1024;

  static const _skippedDirectories = {
    '.git',
    '.dart_tool',
    '.pub-cache',
    '.pub',
    '.gradle',
    '.idea',
    '.fvm',
    '.symlinks',
    'build',
    'Pods',
    'node_modules',
    'DerivedData',
    'ephemeral',
    '.plugin_symlinks',
    'xcuserdata',
  };

  /// Loads the project at [directory].
  static Future<Project> load(
    String directory, {
    List<String> exclude = const [],
  }) async {
    final root = p.normalize(p.absolute(directory));
    final dir = Directory(root);
    if (!dir.existsSync()) {
      throw ProjectException('The directory $directory does not exist.');
    }
    final pubspec = File(p.join(root, 'pubspec.yaml'));
    if (!pubspec.existsSync()) {
      final nested = _nestedProjects(dir);
      throw ProjectException(
        'No pubspec.yaml found in $directory.'
        '${nested.isEmpty ? '' : '\nProjects found below it: ${nested.join(', ')}.'
                  '\nPass one with --path.'}',
      );
    }
    final YamlMap node;
    try {
      if (pubspec.lengthSync() > maxFileBytes) {
        throw const ProjectException('pubspec.yaml is larger than 1 MB.');
      }
      final parsed = loadYamlNode(pubspec.readAsStringSync());
      if (parsed is! YamlMap) {
        throw const ProjectException('pubspec.yaml is not a YAML mapping.');
      }
      node = parsed;
    } on YamlException catch (e) {
      throw ProjectException(
        'pubspec.yaml is not valid YAML'
        '${e.span == null ? '' : ' (line ${e.span!.start.line + 1})'}: '
        '${e.message}',
      );
    } on FileSystemException {
      throw const ProjectException('pubspec.yaml is not readable text.');
    }

    final globs = [
      for (final e in exclude) Glob(e, context: p.posix, recursive: true),
    ];
    final files = <String>[];
    final oversized = <String>[];
    final excluded = <String>[];
    _walk(dir, '', globs, files, oversized, excluded);
    files.sort();
    return Project._(
      root: root,
      pubspecNode: node,
      files: files,
      oversized: oversized,
      excluded: excluded,
      git: await GitInfo.load(root),
    );
  }

  static List<String> _nestedProjects(Directory dir) {
    final found = <String>[];
    void visit(Directory d, int depth) {
      if (depth > 3 || found.length >= 8) return;
      try {
        for (final e in d.listSync(followLinks: false)) {
          if (e is! Directory) continue;
          final name = p.basename(e.path);
          if (_skippedDirectories.contains(name) || name.startsWith('.')) {
            continue;
          }
          if (File(p.join(e.path, 'pubspec.yaml')).existsSync()) {
            found.add(p.relative(e.path, from: dir.path));
          } else {
            visit(e, depth + 1);
          }
        }
      } on FileSystemException {
        // Unreadable directory: nothing to suggest.
      }
    }

    visit(dir, 1);
    return found..sort();
  }

  static void _walk(
    Directory dir,
    String prefix,
    List<Glob> exclude,
    List<String> files,
    List<String> oversized,
    List<String> excluded,
  ) {
    final List<FileSystemEntity> entries;
    try {
      // Links are not followed: they could lead outside the project.
      entries = dir.listSync(followLinks: false);
    } on FileSystemException {
      return;
    }
    for (final entry in entries) {
      final name = p.basename(entry.path);
      final rel = prefix.isEmpty ? name : '$prefix/$name';
      if (_skippedDirectories.contains(name) && entry is Directory) continue;
      if (exclude.any((g) => g.matches(rel))) {
        excluded.add(rel);
        continue;
      }
      if (entry is Directory) {
        _walk(entry, rel, exclude, files, oversized, excluded);
      } else if (entry is File) {
        files.add(rel);
        try {
          if (entry.lengthSync() > maxFileBytes && _isText(rel)) {
            oversized.add(rel);
          }
        } on FileSystemException {
          // Vanished while walking.
        }
      }
    }
  }

  /// Absolute project directory.
  final String root;

  /// Parsed `pubspec.yaml`, with source positions.
  final YamlMap pubspecNode;

  /// Every file, relative to [root] with forward slashes.
  final List<String> files;

  /// Text files that were too large to scan.
  final List<String> oversized;

  /// Files and folders that the configuration leaves out.
  final List<String> excluded;

  /// Git state.
  final GitInfo git;

  /// Text files whose encoding could not be read.
  final unreadable = <String>{};

  late final Set<String> _fileSet = files.toSet();
  final _text = <String, String?>{};
  final _dart = <String, DartSource>{};

  /// Package name.
  String get name => switch (pubspecNode['name']) {
    final String s => s,
    _ => p.basename(root),
  };

  /// Whether [path] exists.
  bool exists(String path) => _fileSet.contains(path);

  /// Absolute path of a project file.
  String absolute(String path) => p.joinAll([root, ...path.split('/')]);

  /// Text of [path], or null when it is missing, binary or too large.
  String? read(String path) => _text.putIfAbsent(path, () {
    if (!_fileSet.contains(path)) return null;
    final text = readBounded(absolute(path));
    if (text == null && _isText(path) && !oversized.contains(path)) {
      unreadable.add(path);
    }
    return text;
  });

  /// Reads a text file of at most [maxFileBytes].
  static String? readBounded(String absolutePath) {
    try {
      final file = File(absolutePath);
      if (!file.existsSync() || file.lengthSync() > maxFileBytes) return null;
      final bytes = file.readAsBytesSync();
      // Windows PowerShell 5 writes UTF-16 when output is redirected.
      final wide = _utf16(bytes);
      if (wide != null) return wide.replaceAll('\r\n', '\n');
      if (bytes.take(1024).contains(0)) return null;
      return utf8
          .decode(bytes, allowMalformed: true)
          .replaceAll('\r\n', '\n')
          .replaceFirst('\uFEFF', '');
    } on FileSystemException {
      return null;
    }
  }

  static String? _utf16(List<int> bytes) {
    if (bytes.length < 2) return null;
    final little = bytes[0] == 0xFF && bytes[1] == 0xFE;
    if (!little && !(bytes[0] == 0xFE && bytes[1] == 0xFF)) return null;
    return String.fromCharCodes([
      for (var i = 2; i + 1 < bytes.length; i += 2)
        little ? bytes[i] | bytes[i + 1] << 8 : bytes[i] << 8 | bytes[i + 1],
    ]);
  }

  final _lines = <String, List<String>>{};

  /// Lines of [path], or an empty list when it cannot be read.
  List<String> lines(String path) =>
      _lines.putIfAbsent(path, () => read(path)?.split('\n') ?? const []);

  /// SHA-256 of [path], or null when it is missing or large.
  String? hash(String path) {
    try {
      final file = File(absolute(path));
      if (!_fileSet.contains(path) || file.lengthSync() > maxFileBytes) {
        return null;
      }
      return sha256.convert(file.readAsBytesSync()).toString();
    } on FileSystemException {
      return null;
    }
  }

  /// Files matching [pattern].
  Iterable<String> where(RegExp pattern) => files.where(pattern.hasMatch);

  /// Lexed Dart source of [path].
  DartSource? dart(String path) {
    final cached = _dart[path];
    if (cached != null) return cached;
    final text = read(path);
    return text == null ? null : _dart[path] = DartSource(text);
  }

  /// Hand-written Dart files below `lib/`, including packages kept inside
  /// the project.
  late final List<String> libDart = [
    for (final f in files)
      if (_libPath.hasMatch(f) && !isGenerated(f)) f,
  ];

  static final _libPath = RegExp(
    r'^(?:(?:packages|modules|features|plugins|core|shared)/(?:[^/]+/){1,2})?lib/.*\.dart$',
  );

  static final _generatedName = RegExp(
    r'(\.(g|gr|freezed|mocks|config|pb|pbenum|pbgrpc|pbjson|pbserver|chopper|swagger|reflectable|tailor|gen|drift|realm)\.dart$)'
    r'|(^|/)(app_localizations\w*|messages_\w+|l10n|firebase_options\w*|generated_plugin_registrant|frb_generated\w*)\.dart$'
    r'|(^|/)(generated|gen|\.dart_tool)/',
  );

  /// Whether a Dart file looks generated.
  bool isGenerated(String path) {
    if (_generatedName.hasMatch(path)) return true;
    final text = read(path);
    if (text == null) return false;
    final head = text.length > 600 ? text.substring(0, 600) : text;
    return RegExp(
      r'GENERATED CODE|GENERATED FILE|DO NOT (?:EDIT|MODIFY)|AUTO-?GENERATED|automatically generated',
      caseSensitive: false,
    ).hasMatch(head);
  }

  /// Whether [path] is test, example or fixture content.
  static bool isTestPath(String path) => RegExp(
    r'(^|/)(test|tests|integration_test|test_driver|example|examples|fixtures|testdata|mocks?)/|_test\.dart$',
  ).hasMatch(path);

  static final _textName = RegExp(
    r'\.(dart|ya?ml|json|arb|xml|plist|entitlements|xcconfig|xcprivacy|pbxproj|gradle|kts|properties|kt|java|swift|m|mm|h|cc|cpp|rc|js|mjs|cjs|ts|html|env|toml|cfg|ini|conf|txt|md|rb|sh|ps1|bat|cmake|rules|pem|key|py)$'
    r'|(^|/)(\.env[^/]*|Podfile|Fastfile|Appfile|Dockerfile|CMakeLists\.txt|\.firebaserc|\.gitignore|\.npmrc|\.netrc)$',
  );

  /// Files without an extension are included: private keys are often named
  /// `id_rsa`.
  static bool _isText(String path) =>
      _textName.hasMatch(path) || !path.split('/').last.contains('.');

  /// Every text file worth scanning.
  late final List<String> textFiles = files.where(_isText).toList();

  /// Kind of project.
  late final ProjectKind kind = () {
    final deps = section('dependencies');
    final flutter = pubspecNode['flutter'];
    if (flutter is YamlMap && flutter['plugin'] != null) {
      return ProjectKind.plugin;
    }
    if (!deps.containsKey('flutter')) return ProjectKind.dart;
    return platforms.isEmpty ? ProjectKind.package : ProjectKind.app;
  }();

  /// Whether this is an application.
  bool get isApp => kind == ProjectKind.app;

  /// Platforms with a runner in the project.
  late final Set<AuditPlatform> platforms = {
    if (files.any((f) => f.startsWith('android/app/'))) AuditPlatform.android,
    if (files.any((f) => f.startsWith('ios/Runner'))) AuditPlatform.ios,
    if (exists('web/index.html')) AuditPlatform.web,
    if (exists('windows/CMakeLists.txt')) AuditPlatform.windows,
    if (files.any((f) => f.startsWith('macos/Runner'))) AuditPlatform.macos,
    if (exists('linux/CMakeLists.txt')) AuditPlatform.linux,
  };

  /// A dependency section of the pubspec as plain keys and nodes.
  Map<String, YamlNode> section(String key) {
    final node = pubspecNode[key];
    if (node is! YamlMap) return const {};
    return {
      for (final e in node.nodes.entries)
        if (e.key case YamlScalar(value: final String name)) name: e.value,
    };
  }

  /// Line of a key in a dependency section.
  int? sectionLine(String key, String name) {
    final node = pubspecNode[key];
    if (node is! YamlMap) return null;
    for (final k in node.nodes.keys) {
      if (k is YamlScalar && k.value == name) return k.span.start.line + 1;
    }
    return null;
  }

  /// Line of a top-level pubspec key.
  int? pubspecLine(String key) {
    for (final k in pubspecNode.nodes.keys) {
      if (k is YamlScalar && k.value == key) return k.span.start.line + 1;
    }
    return null;
  }

  /// Path of the lockfile. In a pub workspace it belongs to the workspace
  /// root, so null here does not always mean it is missing.
  bool get inWorkspace => pubspecNode['resolution'] == 'workspace';

  /// Parsed lockfile, or null when there is none.
  late final Map<String, LockedPackage>? lock = () {
    final text = read('pubspec.lock');
    if (text == null) return null;
    final Object? doc;
    try {
      doc = loadYaml(text);
    } on YamlException {
      throw const FormatException('pubspec.lock is not valid YAML');
    }
    final packages = doc is YamlMap ? doc['packages'] : null;
    if (packages is! YamlMap) return <String, LockedPackage>{};
    final out = <String, LockedPackage>{};
    for (final e in packages.entries) {
      final v = e.value;
      if (e.key is! String || v is! YamlMap) continue;
      final description = v['description'];
      final d = description is YamlMap ? description : null;
      out[e.key as String] = LockedPackage(
        name: e.key as String,
        version: '${v['version']}',
        source: '${v['source']}',
        dependency: '${v['dependency']}',
        url: d?['url']?.toString(),
        resolvedRef: d?['resolved-ref']?.toString(),
      );
    }
    return out;
  }();

  /// Packages resolved by `pub get`, or null before it has run.
  late final Map<String, ResolvedPackage>? packages = () {
    final json = _json(p.join(root, '.dart_tool', 'package_config.json'));
    if (json == null) return null;
    final base = Uri.directory(p.join(root, '.dart_tool'));
    final out = <String, ResolvedPackage>{};
    final list = json['packages'];
    if (list is! List) return null;
    for (final entry in list) {
      if (entry is! Map) continue;
      final name = entry['name'], uri = entry['rootUri'];
      if (name is! String || uri is! String) continue;
      try {
        final resolved = base.resolve(uri);
        if (!resolved.isScheme('file')) continue;
        out[name] = ResolvedPackage(name, p.normalize(resolved.toFilePath()));
      } on Object {
        continue;
      }
    }
    return out;
  }();

  /// Native plugins for [platform] that ship in a release build, or null when
  /// packages have not been resolved.
  List<ResolvedPackage>? plugins(AuditPlatform platform) {
    final json = _json(p.join(root, '.flutter-plugins-dependencies'));
    final all = json?['plugins'];
    final list = all is Map ? all[platform.name] : null;
    if (list is! List) return packages == null ? null : const [];
    return [
      for (final e in list)
        if (e is Map &&
            e['name'] is String &&
            e['path'] is String &&
            e['dev_dependency'] != true)
          ResolvedPackage(
            e['name'] as String,
            p.normalize(e['path'] as String),
          ),
    ];
  }

  /// Whether every plugin for [platform] can be read from disk. False before
  /// `flutter pub get`, or when its output came from another machine.
  bool pluginsReadable(AuditPlatform platform) {
    final list = plugins(platform);
    return list != null && list.every((l) => Directory(l.root).existsSync());
  }

  /// Local packages this app uses that live outside the audited directory.
  late final List<String> outsidePackages = [
    for (final e in {
      ...section('dependencies'),
      ...section('dependency_overrides'),
    }.entries)
      if (e.value case YamlMap(nodes: _) && final YamlMap node)
        if (node['path'] case final String path)
          if (!p.isWithin(root, p.normalize(p.join(root, path)))) e.key,
  ];

  /// Flutter SDK used to resolve the project, if it can be located.
  late final String? flutterRoot = () {
    final config = _json(p.join(root, '.dart_tool', 'package_config.json'));
    final candidates = <String?>[
      if (config?['flutterRoot'] case final String uri)
        Uri.tryParse(uri)?.toFilePath(),
      Platform.environment['FLUTTER_ROOT'],
      if (findExecutable('flutter', untrusted: root) case final String exe)
        p.dirname(p.dirname(File(exe).resolveSymbolicLinksSync())),
    ];
    for (final c in candidates.nonNulls) {
      if (Directory(p.join(c, 'packages', 'flutter_tools')).existsSync()) {
        return c;
      }
    }
    return null;
  }();

  /// Default SDK levels of the Flutter Gradle plugin, such as
  /// `targetSdkVersion`, read from the local Flutter SDK.
  late final Map<String, int> flutterGradleDefaults = () {
    final sdk = flutterRoot;
    if (sdk == null) return const <String, int>{};
    final base = p.join(sdk, 'packages', 'flutter_tools', 'gradle', 'src');
    for (final rel in const [
      'main/kotlin/FlutterExtension.kt',
      'main/groovy/flutter.groovy',
    ]) {
      final text = readBounded(p.joinAll([base, ...rel.split('/')]));
      if (text == null) continue;
      return {
        for (final m in RegExp(
          r'(compileSdkVersion|minSdkVersion|targetSdkVersion)\s*(?::\s*Int)?\s*=\s*(\d+)',
        ).allMatches(text))
          m[1]!: int.parse(m[2]!),
      };
    }
    return const <String, int>{};
  }();

  static Map<String, Object?>? _json(String path) {
    final text = readBounded(path);
    if (text == null) return null;
    try {
      final json = jsonDecode(text);
      return json is Map<String, Object?> ? json : null;
    } on FormatException {
      return null;
    }
  }

  /// Decodes a JSON project file. Throws [FormatException] when malformed.
  Map<String, Object?>? json(String path) {
    final text = read(path);
    if (text == null) return null;
    final json = jsonDecode(text);
    return json is Map<String, Object?> ? json : null;
  }

  /// App-level Gradle file.
  late final String? gradlePath = const [
    'android/app/build.gradle.kts',
    'android/app/build.gradle',
  ].where(exists).firstOrNull;

  /// Parsed app-level Gradle file.
  late final GradleBlock? gradle = () {
    final text = gradlePath == null ? null : read(gradlePath!);
    return text == null ? null : parseGradle(text);
  }();

  /// Path of the main Android manifest.
  static const manifestPath = 'android/app/src/main/AndroidManifest.xml';

  /// Main Android manifest.
  late final AndroidManifest? manifest = () {
    final text = read(manifestPath);
    return text == null ? null : AndroidManifest.parse(text);
  }();

  /// Manifests that end up in some release build: `main`, `release` and
  /// flavours, but not `debug` or `profile`.
  late final Map<String, AndroidManifest> releaseManifests = {
    for (final path in where(
      RegExp(
        r'^android/app/src/(?!(?:\w*[dD]ebug|\w*[pP]rofile|test|androidTest)/)\w+/AndroidManifest\.xml$',
      ),
    ))
      if (read(path) case final String text) path: AndroidManifest.parse(text),
  };

  /// iOS Info.plist path.
  static const iosPlistPath = 'ios/Runner/Info.plist';

  /// iOS Info.plist.
  late final Plist? iosPlist = () {
    final text = read(iosPlistPath);
    return text == null ? null : Plist.parse(text);
  }();
}

/// Which files git tracks.
class GitInfo {
  GitInfo._(this._tracked, this._untracked, this._ignored);

  /// An unknown state.
  GitInfo.unknown()
    : _tracked = null,
      _untracked = const {},
      _ignored = const {};

  final Set<String>? _tracked;
  final Set<String> _untracked;
  final Set<String> _ignored;

  /// Whether git information is available.
  bool get available => _tracked != null;

  /// Queries git without letting repository configuration run anything.
  static Future<GitInfo> load(String root) async {
    final git = findExecutable('git', untrusted: root);
    if (git == null) return GitInfo.unknown();
    Future<Set<String>?> list(List<String> flags) async {
      final result = await runTool(
        git,
        [
          // Repository config is untrusted: these settings can start programs.
          '-c', 'core.fsmonitor=false',
          '-c', 'core.hooksPath=/dev/null',
          'ls-files', '-z', ...flags,
        ],
        workingDirectory: root,
        environment: const {
          'GIT_OPTIONAL_LOCKS': '0',
          'GIT_TERMINAL_PROMPT': '0',
        },
        timeout: const Duration(seconds: 60),
      );
      if (result == null || result.exitCode != 0) return null;
      return result.stdout.split('\u0000').where((s) => s.isNotEmpty).toSet();
    }

    final tracked = await list(const ['--cached']);
    final untracked = await list(const ['--others', '--exclude-standard']);
    final ignored = await list(const [
      '--others',
      '--ignored',
      '--exclude-standard',
      '--directory',
    ]);
    if (tracked == null || untracked == null || ignored == null) {
      return GitInfo.unknown();
    }
    // Nothing listed at all: the project sits in an ignored folder of a larger
    // repository, so git has nothing to say about its files.
    if (tracked.isEmpty && untracked.isEmpty) return GitInfo.unknown();
    return GitInfo._(tracked, untracked, ignored);
  }

  /// State of [path].
  GitState state(String path) {
    final tracked = _tracked;
    if (tracked == null) return GitState.unknown;
    if (tracked.contains(path)) return GitState.tracked;
    if (_untracked.contains(path)) return GitState.untracked;
    // Only what git itself calls ignored counts as ignored. Submodules and
    // nested repositories are in none of the lists and stay unknown.
    if (_ignored.contains(path)) return GitState.ignored;
    for (var i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1)) {
      if (_ignored.contains(path.substring(0, i + 1))) return GitState.ignored;
    }
    return GitState.unknown;
  }
}
