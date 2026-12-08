class AppConfig {
  const AppConfig._();

  static const String appTitle = 'KawalOps Companion';
  static const String appVersion = '1.0.0+1';

  static const String defaultApiBaseUrl = String.fromEnvironment(
    'KAWALOPS_API_BASE_URL',
    defaultValue: 'https://api.kwo.neuracakrawira.asia',
  );

  // Optional compile-time credentials strictly for isolated Play Console reviewer demo builds.
  static const String reviewerDemoEmail = String.fromEnvironment(
    'KAWALOPS_REVIEWER_EMAIL',
    defaultValue: '',
  );
  static const String reviewerDemoPassword = String.fromEnvironment(
    'KAWALOPS_REVIEWER_PASSWORD',
    defaultValue: '',
  );
}
