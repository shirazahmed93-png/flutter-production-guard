/// Rules about packages and the lockfile.
library;

import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:pub_semver/pub_semver.dart';
import 'package:yaml/yaml.dart';

import '../core/engine.dart' show licenseInventory;
import '../core/model.dart';
import '../core/project.dart';
import '../core/rule.dart';
import 'pub_api.dart';

const _module = AuditModule.dependencies;
const _category = AuditCategory.dependencies;

/// The version constraint of a dependency node, or null when it has none
/// (SDK, git and path dependencies).
String? _constraint(YamlNode node) {
  final value = node is YamlMap ? node['version'] : node.value;
  if (node is YamlMap &&
      (node['git'] != null || node['path'] != null || node['sdk'] != null)) {
    return null;
  }
  return value == null ? 'any' : '$value';
}

Version? _version(String text) {
  try {
    return Version.parse(text);
  } on FormatException {
    return null;
  }
}

Future<void> _forEachHosted(
  AuditContext context,
  RuleReport report,
  bool Function(LockedPackage) where,
  Future<void> Function(LockedPackage package, PubApi pub) visit,
) async {
  final lock = context.project.lock;
  if (lock == null) return report.skip('Needs pubspec.lock');
  final wanted = lock.values
      .where((l) => l.source == 'hosted' && where(l))
      .toList();
  final packages = wanted.where((l) => l.isPubDev).toList();
  final other = wanted.length - packages.length;
  if (packages.isEmpty && other > 0) {
    return report.skip(
      'None of the $other hosted packages comes from pub.dev, and packages '
      'from other servers are never looked up',
    );
  }
  try {
    // Results are visited in lockfile order, so reports are deterministic.
    await Future.wait([
      for (final package in packages) context.pub!.metadata(package.name),
    ]);
    for (final package in packages) {
      await visit(package, context.pub!);
    }
    if (other > 0) {
      report.note = '$other package(s) from other servers were not looked up';
    }
  } on PubApiException catch (e) {
    if (report.findings.isEmpty) return report.skip(e.message);
    report.note = 'Incomplete: ${e.message}';
  }
}

/// Dependency rules.
final dependencyRules = <Rule>[
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-001',
      title: 'pubspec.lock is missing or not committed',
      module: _module,
      category: _category,
      severity: Severity.medium,
      why:
          'Without a committed lockfile every machine can build with '
          'different package versions, including your release machine.',
      fix: 'Commit pubspec.lock for applications.',
      references: ['https://dart.dev/tools/pub/private-files#pubspec-lock'],
    ),
    (context, report) {
      final project = context.project;
      if (!project.isApp) {
        return report.notApplicable('Packages do not commit a lockfile');
      }
      if (project.inWorkspace) {
        return report.notApplicable('The lockfile is in the workspace root');
      }
      if (!project.exists('pubspec.lock')) {
        report.add('There is no pubspec.lock', key: 'missing');
      } else if (project.git.available &&
          project.git.state('pubspec.lock') != GitState.tracked) {
        report.add(
          'pubspec.lock is not committed to git',
          path: 'pubspec.lock',
          key: 'untracked',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-002',
      title: 'Lockfile does not match pubspec.yaml',
      module: _module,
      category: _category,
      severity: Severity.high,
      why:
          'The next "pub get" will silently change versions, so what you '
          'tested is not what you build.',
      fix: 'Run "flutter pub get" and commit the new pubspec.lock.',
      references: ['https://dart.dev/tools/pub/cmd/pub-get#--enforce-lockfile'],
    ),
    (context, report) {
      final project = context.project;
      final lock = project.lock;
      if (lock == null) return report.notApplicable('No pubspec.lock');
      final overrides = {
        ...project.section('dependency_overrides').keys,
        if (project.exists('pubspec_overrides.yaml')) ...lock.keys,
      };
      for (final section in const ['dependencies', 'dev_dependencies']) {
        for (final e in project.section(section).entries) {
          if (overrides.contains(e.key)) continue;
          final locked = lock[e.key];
          final line = project.sectionLine(section, e.key);
          if (locked == null) {
            report.add(
              '${e.key} is in pubspec.yaml but not in pubspec.lock',
              path: 'pubspec.yaml',
              line: line,
              key: e.key,
            );
            continue;
          }
          final constraint = _constraint(e.value);
          final version = _version(locked.version);
          if (constraint == null || version == null) continue;
          final VersionConstraint parsed;
          try {
            parsed = VersionConstraint.parse(constraint);
          } on FormatException {
            continue;
          }
          if (!parsed.allows(version)) {
            report.add(
              '${e.key} is locked at ${locked.version}, but pubspec.yaml asks '
              'for $constraint',
              path: 'pubspec.yaml',
              line: line,
              key: e.key,
            );
          }
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-003',
      title: 'Dependency override in use',
      module: _module,
      category: _category,
      severity: Severity.medium,
      why:
          'An override forces a version that other packages say they do not '
          'support, and it stays in place long after the reason is gone.',
      fix:
          'Remove the override once the packages agree again, or write down '
          'the reason in a suppression with an expiry date.',
      references: [
        'https://dart.dev/tools/pub/dependencies#dependency-overrides',
      ],
    ),
    (context, report) {
      final project = context.project;
      for (final e in project.section('dependency_overrides').entries) {
        final path = e.value is YamlMap && (e.value as YamlMap)['path'] != null;
        report.add(
          '${e.key} is overridden${path ? ' with a local path' : ''}',
          path: 'pubspec.yaml',
          line: project.sectionLine('dependency_overrides', e.key),
          key: e.key,
        );
      }
      if (project.exists('pubspec_overrides.yaml') &&
          project.git.state('pubspec_overrides.yaml') == GitState.tracked) {
        report.add(
          'pubspec_overrides.yaml is committed, so it applies to everyone',
          path: 'pubspec_overrides.yaml',
          key: 'file',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-004',
      title: 'Dependency without an upper version limit',
      module: _module,
      category: _category,
      severity: Severity.medium,
      why: 'The next upgrade can pull in a breaking major version.',
      fix: 'Use a caret constraint such as ^1.2.3.',
      references: [
        'https://dart.dev/tools/pub/dependencies#version-constraints',
      ],
    ),
    (context, report) {
      final project = context.project;
      final overridden = project.section('dependency_overrides').keys.toSet();
      for (final section in const ['dependencies', 'dev_dependencies']) {
        for (final e in project.section(section).entries) {
          final constraint = _constraint(e.value);
          // An override decides the version, so the constraint is moot.
          if (constraint == null || overridden.contains(e.key)) continue;
          final VersionConstraint parsed;
          try {
            parsed = VersionConstraint.parse(constraint);
          } on FormatException {
            continue;
          }
          final open =
              parsed.isAny || parsed is VersionRange && parsed.max == null;
          // intl is pinned by the Flutter SDK, so "any" is the documented use.
          if (!open || e.key == 'intl') continue;
          report.add(
            '${e.key}: "$constraint" allows any future version',
            path: 'pubspec.yaml',
            line: project.sectionLine(section, e.key),
            key: e.key,
            severity: section == 'dependencies'
                ? Severity.medium
                : Severity.low,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-005',
      title: 'Git dependency not pinned to a commit',
      module: _module,
      category: _category,
      severity: Severity.medium,
      why:
          'A branch can change at any time. Whoever controls that repository '
          'controls code in your app the next time you upgrade.',
      fix: 'Set "ref" to a full commit hash.',
      falsePositives: 'Repositories you own.',
      references: ['https://dart.dev/tools/pub/dependencies#git-packages'],
    ),
    (context, report) {
      final project = context.project;
      for (final section in const [
        'dependencies',
        'dev_dependencies',
        'dependency_overrides',
      ]) {
        for (final e in project.section(section).entries) {
          final node = e.value;
          final git = node is YamlMap ? node['git'] : null;
          if (git == null) continue;
          final url = git is YamlMap ? '${git['url']}' : '$git';
          final ref = git is YamlMap ? git['ref']?.toString() : null;
          final line = project.sectionLine(section, e.key);
          if (url.startsWith('http://') || url.startsWith('git://')) {
            report.add(
              '${e.key} is fetched over an unencrypted connection',
              path: 'pubspec.yaml',
              line: line,
              key: '${e.key} transport',
              severity: Severity.high,
            );
          }
          if (ref == null || !RegExp(r'^[0-9a-f]{7,40}$').hasMatch(ref)) {
            report.add(
              '${e.key} follows ${ref == null ? 'the default branch' : '"$ref"'} '
              'of a git repository',
              path: 'pubspec.yaml',
              line: line,
              key: e.key,
              severity: ref == null ? Severity.medium : Severity.low,
            );
          }
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-006',
      title: 'Dart SDK constraint is missing or outdated',
      module: _module,
      category: _category,
      severity: Severity.medium,
      why:
          'The SDK constraint decides which language version and which '
          'packages you get. Dart 3 and later refuse code without null '
          'safety.',
      fix: 'Set "environment: sdk: ^3.x.0" to the SDK you build with.',
      references: ['https://dart.dev/tools/pub/pubspec#sdk-constraints'],
    ),
    (context, report) {
      final node = context.project.pubspecNode['environment'];
      final sdk = node is YamlMap ? node['sdk']?.toString() : null;
      final line = context.project.pubspecLine('environment');
      if (sdk == null) {
        report.add(
          'pubspec.yaml has no Dart SDK constraint',
          path: 'pubspec.yaml',
          line: line,
          key: 'missing',
        );
        return;
      }
      final VersionConstraint parsed;
      try {
        parsed = VersionConstraint.parse(sdk);
      } on FormatException {
        report.add(
          'The Dart SDK constraint is not valid',
          path: 'pubspec.yaml',
          line: line,
          key: 'invalid',
        );
        return;
      }
      final min = parsed is VersionRange ? parsed.min : null;
      if (min == null || min < Version(2, 12, 0)) {
        report.add(
          'The SDK constraint "$sdk" allows versions without null safety',
          path: 'pubspec.yaml',
          line: line,
          key: 'old',
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-007',
      title: 'Dependency appears to be unused',
      module: _module,
      category: _category,
      severity: Severity.low,
      confidence: Confidence.low,
      why:
          'Unused packages add build time, app size and attack surface. '
          'Unused plugins also add native code and permissions.',
      fix: 'Run "flutter pub remove <package>" if you do not need it.',
      falsePositives:
          'Packages used only through native code, configuration or other '
          'packages.',
    ),
    (context, report) {
      final project = context.project;
      final imported = <String>{};
      final re = RegExp(r'''package:([\w]+)/''');
      for (final f in project.files) {
        if (!f.endsWith('.dart')) continue;
        for (final m in re.allMatches(project.read(f) ?? '')) {
          imported.add(m[1]!);
        }
      }
      final config = [
        for (final f in project.where(
          RegExp(r'^(pubspec|build|analysis_options|l10n)[\w.]*\.yaml$'),
        ))
          project.read(f) ?? '',
      ].join('\n');
      for (final e in project.section('dependencies').entries) {
        final name = e.key;
        final node = e.value;
        // Ad mediation adapters only contain native code.
        if (name.startsWith('gma_mediation_')) continue;
        if (imported.contains(name) ||
            node is YamlMap && node['sdk'] != null ||
            // Fonts, platform implementations and native-only packages are
            // used without an import.
            RegExp(
              r'^(cupertino_icons|material_ui|cupertino_ui)$|_(android|ios|web|macos|windows|linux|darwin|platform_interface|apple|libs|lib|flutter_libs|avfoundation|foundation|wkwebview)(_|$)',
            ).hasMatch(name) ||
            RegExp('packages/$name/').hasMatch(config) ||
            RegExp('package: *$name\\b|\\|$name\\b').hasMatch(config)) {
          continue;
        }
        // Plugins such as firebase_analytics can work without an import, so
        // telling people to remove them could break a live app.
        final native = AuditPlatform.values.any(
          (l) => project.plugins(l)?.any((p) => p.name == name) ?? false,
        );
        report.add(
          native
              ? 'No Dart file imports $name. It is a native plugin and may work '
                    'without an import'
              : 'No Dart file imports $name',
          path: 'pubspec.yaml',
          line: project.sectionLine('dependencies', name),
          key: name,
          severity: native ? Severity.info : Severity.low,
          fix: native
              ? 'Find out what it does in your app before you remove it.'
              : null,
        );
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-008',
      title: 'Development tool listed as an app dependency',
      module: _module,
      category: _category,
      severity: Severity.low,
      why:
          'Tools under "dependencies" constrain the versions your app can '
          'use, and their plugins can end up in the release build.',
      fix: 'Move it to dev_dependencies.',
      falsePositives: 'Packages that build tools on top of these.',
      references: ['https://dart.dev/tools/pub/dependencies#dev-dependencies'],
    ),
    (context, report) {
      final project = context.project;
      if (!project.isApp) return report.notApplicable('Not an app');
      const tools = {
        'build_runner',
        'flutter_lints',
        'lints',
        'very_good_analysis',
        'mockito',
        'mocktail',
        'test',
        'freezed',
        'json_serializable',
        'injectable_generator',
        'retrofit_generator',
        'go_router_builder',
        'auto_route_generator',
        'hive_generator',
        'hive_ce_generator',
        'drift_dev',
        'riverpod_generator',
        'flutter_launcher_icons',
        'flutter_native_splash_cli',
        'custom_lint',
        'dart_code_metrics',
        'envied_generator',
        'flutter_gen_runner',
        'change_app_package_name',
        'flutter_test',
        'integration_test',
      };
      for (final name in project.section('dependencies').keys) {
        if (tools.contains(name)) {
          report.add(
            '$name belongs in dev_dependencies',
            path: 'pubspec.yaml',
            line: project.sectionLine('dependencies', name),
            key: name,
          );
        }
      }
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-009',
      title: 'Package with a copyleft licence',
      module: _module,
      category: _category,
      severity: Severity.medium,
      confidence: Confidence.medium,
      why:
          'GPL and AGPL code in a closed-source app can oblige you to publish '
          'your own source.',
      fix:
          'Check the licence with someone qualified, or replace the package. '
          'This tool does not give legal advice.',
      falsePositives:
          'Open-source apps under a compatible licence, and packages with '
          'several licences.',
      references: ['https://www.gnu.org/licenses/gpl-faq.html'],
    ),
    (context, report) {
      final project = context.project;
      final packages = project.packages;
      if (packages == null) return report.skip('Run "flutter pub get" first');
      final lock = project.lock ?? const <String, LockedPackage>{};
      final inventory = <String, String>{};
      for (final package in packages.values) {
        if (package.name == project.name) continue;
        final locked = lock[package.name];
        if (locked != null && locked.source == 'sdk') continue;
        final license = detectLicense(package.root);
        inventory[package.name] = license;
        if (license.startsWith('GPL') || license.startsWith('AGPL')) {
          report.add(
            '${package.name} appears to be licensed under $license',
            path: 'pubspec.lock',
            key: package.name,
            severity: locked?.dependency == 'direct dev'
                ? Severity.info
                : Severity.medium,
          );
        }
      }
      licenseInventory[project] = Map.fromEntries(
        inventory.entries.toList()..sort((a, b) => a.key.compareTo(b.key)),
      );
    },
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-020',
      title: 'Package version with a known vulnerability',
      module: _module,
      category: _category,
      severity: Severity.high,
      needsNetwork: true,
      why:
          'A published advisory covers the exact version in your lockfile. '
          'The data is what pub.dev serves from the GitHub Advisory Database.',
      fix: 'Upgrade to a fixed version.',
      falsePositives:
          'The advisory may describe a feature you do not use. Read it before '
          'you suppress it.',
      references: [
        'https://dart.dev/tools/pub/security-advisories',
        'https://github.com/advisories?query=ecosystem%3Apub',
      ],
    ),
    (context, report) => _forEachHosted(context, report, (_) => true, (
      package,
      pub,
    ) async {
      final meta = await pub.metadata(package.name);
      final version = _version(package.version);
      if (meta == null || !meta.hasAdvisories || version == null) return;
      for (final a in await pub.advisories(package.name)) {
        if (!a.affects(version)) continue;
        final score = a.score;
        report.add(
          '${package.name} ${package.version}: ${a.summary} (${a.id}'
          '${a.aliases.isEmpty ? '' : ', ${a.aliases.join(', ')}'}'
          '${score == null ? '' : ', CVSS ${score.toStringAsFixed(1)}'})',
          path: 'pubspec.lock',
          key: '${package.name} ${a.id}',
          severity: score == null
              ? Severity.high
              : score >= 9
              ? Severity.critical
              : score >= 7
              ? Severity.high
              : score >= 4
              ? Severity.medium
              : Severity.low,
          fix: a.fixed.isEmpty
              ? 'No fixed version is published. Consider another package.'
              : 'Upgrade ${package.name} to ${a.fixed.join(' or ')} or later.',
        );
      }
    }),
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-021',
      title: 'Discontinued package',
      module: _module,
      category: _category,
      severity: Severity.medium,
      needsNetwork: true,
      why:
          'The publisher has stopped maintaining it. It will not get security '
          'fixes or support new Android, iOS or Flutter versions.',
      fix: 'Move to the suggested replacement or a maintained alternative.',
      references: ['https://dart.dev/tools/pub/publishing#discontinue'],
    ),
    (context, report) => _forEachHosted(context, report, (_) => true, (
      package,
      pub,
    ) async {
      final meta = await pub.metadata(package.name);
      if (meta == null || !meta.discontinued) return;
      report.add(
        '${package.name} is discontinued'
        '${meta.replacedBy == null ? '' : '. Replacement: ${meta.replacedBy}'}',
        path: package.isDirect ? 'pubspec.yaml' : 'pubspec.lock',
        line: package.isDirect
            ? context.project.sectionLine('dependencies', package.name) ??
                  context.project.sectionLine('dev_dependencies', package.name)
            : null,
        key: package.name,
        severity: package.dependency == 'direct main'
            ? Severity.medium
            : Severity.low,
      );
    }),
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-022',
      title: 'Retracted package version',
      module: _module,
      category: _category,
      severity: Severity.medium,
      needsNetwork: true,
      why:
          'The publisher withdrew this exact version, usually because of a bug.',
      fix: 'Run "flutter pub upgrade <package>".',
      references: ['https://dart.dev/tools/pub/publishing#retract'],
    ),
    (context, report) =>
        _forEachHosted(context, report, (_) => true, (package, pub) async {
          final meta = await pub.metadata(package.name);
          if (meta != null && meta.retracted.contains(package.version)) {
            report.add(
              '${package.name} ${package.version} was retracted',
              path: 'pubspec.lock',
              key: package.name,
            );
          }
        }),
  ),
  Rule(
    const RuleInfo(
      id: 'FPG-DEP-023',
      title: 'Direct dependency is a major version behind',
      module: _module,
      category: _category,
      severity: Severity.low,
      needsNetwork: true,
      why:
          'Large gaps get harder to close, and fixes are rarely back-ported to '
          'old major versions.',
      fix: 'Run "flutter pub outdated" and plan the upgrade.',
      references: ['https://dart.dev/tools/pub/cmd/pub-outdated'],
    ),
    (context, report) => _forEachHosted(
      context,
      report,
      (l) => l.dependency == 'direct main',
      (package, pub) async {
        final meta = await pub.metadata(package.name);
        final current = _version(package.version);
        if (meta == null || current == null || meta.discontinued) return;
        if (current.nextBreaking <= meta.latest) {
          report.add(
            '${package.name} ${package.version} is behind the latest stable '
            '${meta.latest}',
            path: 'pubspec.yaml',
            line: context.project.sectionLine('dependencies', package.name),
            key: package.name,
          );
        }
      },
    ),
  ),
];

/// Best-effort SPDX name for the licence file in [root].
String detectLicense(String root) {
  String? text;
  for (final name in const [
    'LICENSE',
    'LICENSE.md',
    'LICENSE.txt',
    'LICENCE',
    'COPYING',
    'License',
  ]) {
    final file = File(p.join(root, name));
    if (file.existsSync()) {
      text = Project.readBounded(file.path);
      break;
    }
  }
  if (text == null) return 'not found';
  final t = text.replaceAll(RegExp(r'\s+'), ' ');
  // Only the opening decides: long files often append third-party notices.
  final head = t.length > 1500 ? t.substring(0, 1500) : t;
  bool has(String s) => head.toLowerCase().contains(s.toLowerCase());
  if (has('GNU AFFERO GENERAL PUBLIC LICENSE')) return 'AGPL-3.0';
  if (has('GNU LESSER GENERAL PUBLIC LICENSE')) return 'LGPL';
  if (has('GNU GENERAL PUBLIC LICENSE')) {
    return has('Version 2,') ? 'GPL-2.0' : 'GPL-3.0';
  }
  if (has('Mozilla Public License')) return 'MPL-2.0';
  if (has('Apache License')) return 'Apache-2.0';
  if (has('Permission is hereby granted, free of charge')) return 'MIT';
  if (has('Permission to use, copy, modify, and/or distribute')) return 'ISC';
  if (has('Redistribution and use in source and binary forms')) {
    return RegExp(
          'neither the name|names? of (?:its|the) contributors',
          caseSensitive: false,
        ).hasMatch(t)
        ? 'BSD-3-Clause'
        : 'BSD-2-Clause';
  }
  if (has('This is free and unencumbered software')) return 'Unlicense';
  return 'unrecognised';
}
