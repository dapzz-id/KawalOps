import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Session & sensitive preference storage strictly backed by Android Keystore.
/// SharedPreferences is intentionally forbidden across the mobile client.
abstract class SecureTokenStore {
  Future<String?> readToken();
  Future<void> writeToken(String? token);

  Future<String?> readApiBaseUrl();
  Future<void> writeApiBaseUrl(String baseUrl);

  Future<String?> readFcmToken();
  Future<void> writeFcmToken(String? token);

  Future<bool> readBiometricEnabled();
  Future<void> writeBiometricEnabled(bool enabled);

  Future<String?> readThemeMode();
  Future<void> writeThemeMode(String mode);

  Future<void> clearSessionSecrets();
}

class AndroidKeystoreTokenStore implements SecureTokenStore {
  AndroidKeystoreTokenStore({FlutterSecureStorage? storage})
    : _storage =
          storage ??
          const FlutterSecureStorage(
            aOptions: AndroidOptions.defaultOptions,
          );

  static const _kTokenKey = 'kawalops_jwt_session';
  static const _kApiBaseUrlKey = 'kawalops_api_base_url';
  static const _kFcmTokenKey = 'kawalops_fcm_device_token';
  static const _kBiometricKey = 'kawalops_biometric_lock_enabled';
  static const _kThemeKey = 'kawalops_theme_mode';

  final FlutterSecureStorage _storage;

  @override
  Future<String?> readToken() => _storage.read(key: _kTokenKey);

  @override
  Future<void> writeToken(String? token) async {
    if (token == null || token.isEmpty) {
      await _storage.delete(key: _kTokenKey);
    } else {
      await _storage.write(key: _kTokenKey, value: token);
    }
  }

  @override
  Future<String?> readApiBaseUrl() => _storage.read(key: _kApiBaseUrlKey);

  @override
  Future<void> writeApiBaseUrl(String baseUrl) =>
      _storage.write(key: _kApiBaseUrlKey, value: baseUrl);

  @override
  Future<String?> readFcmToken() => _storage.read(key: _kFcmTokenKey);

  @override
  Future<void> writeFcmToken(String? token) async {
    if (token == null || token.isEmpty) {
      await _storage.delete(key: _kFcmTokenKey);
    } else {
      await _storage.write(key: _kFcmTokenKey, value: token);
    }
  }

  @override
  Future<bool> readBiometricEnabled() async {
    final val = await _storage.read(key: _kBiometricKey);
    return val == 'true';
  }

  @override
  Future<void> writeBiometricEnabled(bool enabled) =>
      _storage.write(key: _kBiometricKey, value: enabled ? 'true' : 'false');

  @override
  Future<String?> readThemeMode() => _storage.read(key: _kThemeKey);

  @override
  Future<void> writeThemeMode(String mode) =>
      _storage.write(key: _kThemeKey, value: mode);

  @override
  Future<void> clearSessionSecrets() async {
    await _storage.delete(key: _kTokenKey);
    await _storage.delete(key: _kFcmTokenKey);
  }
}
