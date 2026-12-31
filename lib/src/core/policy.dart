/// Store and platform policy facts that change over time.
///
/// Every entry carries its source and the date it was last checked, so a stale
/// release of this package says so instead of giving outdated advice quietly.
library;

/// A value that takes effect on a date.
class DatedValue {
  /// Creates a dated value.
  const DatedValue(this.effective, this.value);

  /// ISO date the value takes effect.
  final String effective;

  /// The value.
  final int value;
}

/// The policy data this version ships with.
abstract final class Policy {
  /// The day every entry in this file was last checked against its source.
  static final verifiedOn = DateTime.utc(2026, 12, 31);

  /// After this many days the audit warns that the policy data may be stale.
  static const staleAfterDays = 270;

  /// Whether the data should be treated as stale at [now].
  static bool isStale(DateTime now) =>
      now.difference(verifiedOn).inDays > staleAfterDays;

  /// Source for [playTargetSdk].
  static const playTargetSdkSource =
      'https://developer.android.com/google/play/requirements/target-sdk';

  static const _playTargetSdk = [
    DatedValue('2023-08-31', 33),
    DatedValue('2024-08-31', 34),
    DatedValue('2025-08-31', 35),
    DatedValue('2026-08-31', 36),
  ];

  /// Lowest target API level Google Play accepts for new phone apps and
  /// updates at [now].
  static int playTargetSdk(DateTime now) => _at(_playTargetSdk, now);

  static int _at(List<DatedValue> values, DateTime now) {
    var current = values.first.value;
    for (final v in values) {
      if (!now.isBefore(DateTime.parse('${v.effective}T00:00:00Z'))) {
        current = v.value;
      }
    }
    return current;
  }

  /// Source for [nodeDecommission].
  static const nodeSource =
      'https://docs.cloud.google.com/functions/docs/runtime-support';

  /// Cloud Functions Node.js major version to its deprecation and
  /// decommission dates.
  static const nodeDecommission = {
    10: ('2024-01-30', '2025-01-30'),
    12: ('2024-01-30', '2025-01-30'),
    14: ('2024-01-30', '2025-01-30'),
    16: ('2024-01-30', '2025-01-30'),
    18: ('2025-04-30', '2025-10-30'),
    20: ('2026-04-30', '2026-10-30'),
    22: ('2027-04-30', '2027-10-31'),
    24: ('2028-04-30', '2028-10-31'),
  };

  /// Source for [restrictedPermissions].
  static const permissionSource =
      'https://support.google.com/googleplay/android-developer/answer/9888170';

  /// Permissions that need a Play Console declaration or are limited to
  /// specific kinds of app.
  static const restrictedPermissions = {
    'READ_SMS': 'only default SMS or Assistant handlers may use it',
    'SEND_SMS': 'only default SMS or Assistant handlers may use it',
    'RECEIVE_SMS': 'only default SMS or Assistant handlers may use it',
    'RECEIVE_MMS': 'only default SMS or Assistant handlers may use it',
    'RECEIVE_WAP_PUSH': 'only default SMS or Assistant handlers may use it',
    'READ_CALL_LOG': 'only default Phone or Assistant handlers may use it',
    'WRITE_CALL_LOG': 'only default Phone or Assistant handlers may use it',
    'PROCESS_OUTGOING_CALLS':
        'only default Phone or Assistant handlers may use it',
    'ACCESS_BACKGROUND_LOCATION':
        'background location needs a Play Console declaration',
    'MANAGE_EXTERNAL_STORAGE':
        'all-files access needs a Play Console declaration',
    'READ_MEDIA_IMAGES':
        'allowed only when the system photo picker is not enough',
    'READ_MEDIA_VIDEO':
        'allowed only when the system photo picker is not enough',
    'QUERY_ALL_PACKAGES': 'needs a Play Console declaration',
    'REQUEST_INSTALL_PACKAGES': 'needs a Play Console declaration',
    'USE_EXACT_ALARM': 'limited to alarm and calendar apps',
    'USE_FULL_SCREEN_INTENT': 'limited to alarm and calling apps by default',
    'BODY_SENSORS_BACKGROUND': 'reviewed case by case',
  };

  /// Runtime permissions that users see and that Play's Data safety form
  /// usually has to cover.
  static const sensitivePermissions = {
    'CAMERA',
    'RECORD_AUDIO',
    'ACCESS_FINE_LOCATION',
    'ACCESS_COARSE_LOCATION',
    'READ_CONTACTS',
    'WRITE_CONTACTS',
    'GET_ACCOUNTS',
    'READ_CALENDAR',
    'WRITE_CALENDAR',
    'READ_PHONE_STATE',
    'READ_PHONE_NUMBERS',
    'CALL_PHONE',
    'BODY_SENSORS',
    'ACTIVITY_RECOGNITION',
    'SYSTEM_ALERT_WINDOW',
    'READ_EXTERNAL_STORAGE',
    'WRITE_EXTERNAL_STORAGE',
    'READ_MEDIA_AUDIO',
  };

  /// Source for the Apple SDK requirement shown as a manual check.
  static const appleSdkSource =
      'https://developer.apple.com/news/upcoming-requirements/';
}
