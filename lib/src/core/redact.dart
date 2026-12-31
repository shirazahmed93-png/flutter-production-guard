/// Secret patterns and redaction.
///
/// Redaction is applied twice: rules never put a raw secret in a message, and
/// the engine passes every string through [Redactor.clean] before a reporter
/// can see it.
library;

import 'dart:math' as math;

/// A credential format that can be recognised by shape alone.
class SecretPattern {
  /// Creates a pattern.
  const SecretPattern(this.name, this.source, {this.critical = true});

  /// Human-readable credential name.
  final String name;

  /// Regular expression source.
  final String source;

  /// Whether possession of the value is enough to act as the owner.
  final bool critical;
}

/// Known credential formats.
const secretPatterns = <SecretPattern>[
  SecretPattern(
    'AWS access key ID',
    r'\b(?:AKIA|ASIA)[A-Z2-7]{16}\b',
    critical: false,
  ),
  SecretPattern('GitHub token', r'\bgh[pousr]_[A-Za-z0-9]{36,255}\b'),
  SecretPattern(
    'GitHub fine-grained token',
    r'\bgithub_pat_[A-Za-z0-9_]{60,255}\b',
  ),
  SecretPattern('GitLab token', r'\bglpat-[A-Za-z0-9_\-]{20,}\b'),
  SecretPattern('Slack token', r'\bxox[abeoprs]-[A-Za-z0-9\-]{10,}\b'),
  SecretPattern(
    'Slack webhook URL',
    r'https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{16,}',
  ),
  SecretPattern('Stripe live secret key', r'\b[sr]k_live_[A-Za-z0-9]{16,}\b'),
  SecretPattern(
    'Stripe test secret key',
    r'\b[sr]k_test_[A-Za-z0-9]{16,}\b',
    critical: false,
  ),
  SecretPattern(
    'Razorpay live key ID',
    r'\brzp_live_[A-Za-z0-9]{14,}\b',
    critical: false,
  ),
  SecretPattern(
    'SendGrid API key',
    r'\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}',
  ),
  SecretPattern('OpenAI API key', r'\bsk-(?:proj|svcacct|admin)-[\w\-]{20,}'),
  SecretPattern('Anthropic API key', r'\bsk-ant-[\w\-]{20,}'),
  SecretPattern('Google OAuth client secret', r'\bGOCSPX-[\w\-]{20,}'),
  SecretPattern('npm token', r'\bnpm_[A-Za-z0-9]{36}\b'),
  SecretPattern('Telegram bot token', r'\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b'),
  SecretPattern(
    'Firebase Cloud Messaging server key',
    r'\bAAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{100,}',
  ),
  SecretPattern(
    'Mapbox secret token',
    r'\bsk\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}',
  ),
];

/// Matches a Google API key. These are public identifiers inside Firebase
/// configuration files, so they are handled separately from [secretPatterns].
final googleApiKey = RegExp(r'\bAIza[A-Za-z0-9_\-]{35}(?![A-Za-z0-9_\-])');

/// Matches the header of a PEM private key.
final privateKeyHeader = RegExp(
  r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----',
);

/// Removes secret-looking values from text.
abstract final class Redactor {
  static final _all = [
    for (final p in secretPatterns) RegExp(p.source),
    googleApiKey,
    // JSON web tokens.
    RegExp(r'\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}'),
    // Credentials in URLs.
    RegExp(r'(?<=://)[^/\s@]+(?=@)'),
    // A PEM body, even when it is cut off.
    RegExp(
      r'-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----[\s\S]*?(?:-----END[^\n]*-----|$)',
    ),
  ];

  /// Describes a value without revealing it.
  static String mask(String value) => '[redacted, ${value.length} characters]';

  /// Replaces every recognised secret in [text] and strips control characters,
  /// so that project content cannot inject terminal escape sequences.
  static String clean(String text) {
    var out = text;
    for (final re in _all) {
      out = out.replaceAllMapped(re, (m) => mask(m[0]!));
    }
    return out.replaceAll(_control, '');
  }

  // Everything below 0x20 except newline and tab, DEL, C1 controls, and the
  // bidirectional overrides used to disguise text.
  static final _control = RegExp(
    '[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]',
  );
}

/// Shannon entropy of [value], in bits per character.
double entropy(String value) {
  if (value.isEmpty) return 0;
  final counts = <int, int>{};
  for (final unit in value.codeUnits) {
    counts[unit] = (counts[unit] ?? 0) + 1;
  }
  var sum = 0.0;
  for (final count in counts.values) {
    final p = count / value.length;
    sum -= p * (math.log(p) / math.ln2);
  }
  return sum;
}
