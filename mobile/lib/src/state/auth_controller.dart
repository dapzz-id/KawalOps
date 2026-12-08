import 'dart:async';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../config/app_config.dart';
import '../models/api_models.dart';
import '../services/api_client.dart';
import 'app_providers.dart';

enum AuthPhase {
  initializing,
  unauthenticated,
  mfaRequired,
  biometricLocked,
  authenticated,
}

class AuthState {
  const AuthState({
    required this.phase,
    this.token,
    this.pendingToken,
    this.totpSecret,
    this.recoveryCodes = const [],
    this.me,
    this.biometricEnabled = false,
    this.biometricSupported = false,
    this.fcmToken,
    this.fcmConfigured = false,
    this.busy = false,
    this.errorMessage,
  });

  final AuthPhase phase;
  final String? token;
  final String? pendingToken;
  final String? totpSecret;
  final List<String> recoveryCodes;
  final AuthMe? me;
  final bool biometricEnabled;
  final bool biometricSupported;
  final String? fcmToken;
  final bool fcmConfigured;
  final bool busy;
  final String? errorMessage;

  AuthState copyWith({
    AuthPhase? phase,
    String? token,
    bool clearToken = false,
    String? pendingToken,
    bool clearPendingToken = false,
    String? totpSecret,
    bool clearTotpSecret = false,
    List<String>? recoveryCodes,
    AuthMe? me,
    bool clearMe = false,
    bool? biometricEnabled,
    bool? biometricSupported,
    String? fcmToken,
    bool clearFcmToken = false,
    bool? fcmConfigured,
    bool? busy,
    String? errorMessage,
    bool clearError = false,
  }) {
    return AuthState(
      phase: phase ?? this.phase,
      token: clearToken ? null : (token ?? this.token),
      pendingToken: clearPendingToken
          ? null
          : (pendingToken ?? this.pendingToken),
      totpSecret: clearTotpSecret ? null : (totpSecret ?? this.totpSecret),
      recoveryCodes: recoveryCodes ?? this.recoveryCodes,
      me: clearMe ? null : (me ?? this.me),
      biometricEnabled: biometricEnabled ?? this.biometricEnabled,
      biometricSupported: biometricSupported ?? this.biometricSupported,
      fcmToken: clearFcmToken ? null : (fcmToken ?? this.fcmToken),
      fcmConfigured: fcmConfigured ?? this.fcmConfigured,
      busy: busy ?? this.busy,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

class AuthController extends Notifier<AuthState> {
  StreamSubscription<String>? _tokenRefreshSub;
  bool _disposed = false;

  @override
  AuthState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _tokenRefreshSub?.cancel();
    });
    Future<void>.microtask(() {
      if (!_disposed) unawaited(_bootstrap());
    });
    return const AuthState(phase: AuthPhase.initializing);
  }

  Future<void> _bootstrap() async {
    final store = ref.read(secureStoreProvider);
    final api = ref.read(apiClientProvider);
    final biometric = ref.read(biometricServiceProvider);

    final savedUrl = await store.readApiBaseUrl();
    if (savedUrl != null && savedUrl.isNotEmpty) {
      api.setBaseUrl(savedUrl);
    }

    final savedToken = await store.readToken();
    final savedFcm = await store.readFcmToken();
    final bioEnabled = await store.readBiometricEnabled();
    final bioSupported = await biometric.isSupported();

    if (savedToken == null || savedToken.isEmpty) {
      state = AuthState(
        phase: AuthPhase.unauthenticated,
        biometricEnabled: bioEnabled,
        biometricSupported: bioSupported,
      );
      return;
    }

    if (bioEnabled && bioSupported) {
      state = AuthState(
        phase: AuthPhase.biometricLocked,
        token: savedToken,
        fcmToken: savedFcm,
        biometricEnabled: bioEnabled,
        biometricSupported: bioSupported,
      );
      return;
    }

    await _hydrateAuthenticatedSession(
      savedToken,
      biometricEnabled: bioEnabled,
      biometricSupported: bioSupported,
    );
  }

  Future<void> _hydrateAuthenticatedSession(
    String token, {
    required bool biometricEnabled,
    required bool biometricSupported,
  }) async {
    final api = ref.read(apiClientProvider);
    final store = ref.read(secureStoreProvider);
    try {
      final me = await api.fetchMe(token: token);
      ref.read(connectivityProvider.notifier).markHealthyResponse();
      state = AuthState(
        phase: AuthPhase.authenticated,
        token: token,
        me: me,
        biometricEnabled: biometricEnabled,
        biometricSupported: biometricSupported,
        fcmToken: state.fcmToken,
      );
      unawaited(_syncFcmRegistration(token));
    } on ApiException catch (e) {
      if (e.statusCode == 401 || e.statusCode == 403) {
        await store.clearSessionSecrets();
        state = AuthState(
          phase: AuthPhase.unauthenticated,
          biometricEnabled: biometricEnabled,
          biometricSupported: biometricSupported,
          errorMessage: 'Session expired. Please sign in again.',
        );
      } else {
        ref.read(connectivityProvider.notifier).markNetworkFailure();
        state = AuthState(
          phase: AuthPhase.authenticated,
          token: token,
          biometricEnabled: biometricEnabled,
          biometricSupported: biometricSupported,
          fcmToken: state.fcmToken,
        );
      }
    }
  }

  Future<void> _syncFcmRegistration(String jwtToken) async {
    final gateway = ref.read(pushGatewayProvider);
    final api = ref.read(apiClientProvider);
    final store = ref.read(secureStoreProvider);

    final fcmToken = await gateway.initializeAndObtainToken();
    final configured = gateway.isConfigured;

    if (fcmToken != null && fcmToken.isNotEmpty) {
      try {
        await api.registerMobileDevice(
          token: jwtToken,
          deviceToken: fcmToken,
          platform: 'android',
          appVersion: AppConfig.appVersion,
        );
        await store.writeFcmToken(fcmToken);
      } catch (_) {
        // Non-fatal during offline startup; will retry next foreground refresh
      }
    }

    state = state.copyWith(fcmToken: fcmToken, fcmConfigured: configured);

    _tokenRefreshSub ??= gateway.onTokenRefresh.listen((newFcmToken) {
      final currentJwt = state.token;
      if (currentJwt != null && newFcmToken.isNotEmpty) {
        unawaited(
          api
              .registerMobileDevice(
                token: currentJwt,
                deviceToken: newFcmToken,
                platform: 'android',
                appVersion: AppConfig.appVersion,
              )
              .then((_) => store.writeFcmToken(newFcmToken))
              .catchError((_) {}),
        );
      }
    });
  }

  Future<void> login({
    required String email,
    required String password,
    required String apiBaseUrl,
  }) async {
    final store = ref.read(secureStoreProvider);
    final api = ref.read(apiClientProvider);

    api.setBaseUrl(apiBaseUrl);
    await store.writeApiBaseUrl(api.baseUrl);

    state = state.copyWith(busy: true, clearError: true);
    try {
      final res = await api.login(email: email, password: password);
      ref.read(connectivityProvider.notifier).markHealthyResponse();

      if (res.mfaRequired) {
        state = state.copyWith(
          phase: AuthPhase.mfaRequired,
          pendingToken: res.token,
          clearTotpSecret: true,
          busy: false,
        );
      } else {
        await store.writeToken(res.token);
        await _hydrateAuthenticatedSession(
          res.token,
          biometricEnabled: state.biometricEnabled,
          biometricSupported: state.biometricSupported,
        );
      }
    } on ApiException catch (e) {
      if (e.isNetworkError) {
        ref.read(connectivityProvider.notifier).markNetworkFailure();
      }
      state = state.copyWith(busy: false, errorMessage: e.message);
    }
  }

  Future<void> requestTotpSetup() async {
    final pending = state.pendingToken;
    if (pending == null) return;
    state = state.copyWith(busy: true, clearError: true);
    try {
      final secret = await ref.read(apiClientProvider).setupTotp(token: pending);
      state = state.copyWith(busy: false, totpSecret: secret);
    } on ApiException catch (e) {
      state = state.copyWith(busy: false, errorMessage: e.message);
    }
  }

  Future<void> verifyMfa(String code) async {
    final pending = state.pendingToken;
    if (pending == null) return;
    final store = ref.read(secureStoreProvider);
    state = state.copyWith(busy: true, clearError: true);
    try {
      final res = await ref
          .read(apiClientProvider)
          .verifyMfa(token: pending, code: code);
      ref.read(connectivityProvider.notifier).markHealthyResponse();
      await store.writeToken(res.token);
      state = state.copyWith(
        clearPendingToken: true,
        clearTotpSecret: true,
        recoveryCodes: res.recoveryCodes,
      );
      await _hydrateAuthenticatedSession(
        res.token,
        biometricEnabled: state.biometricEnabled,
        biometricSupported: state.biometricSupported,
      );
    } on ApiException catch (e) {
      state = state.copyWith(busy: false, errorMessage: e.message);
    }
  }

  void cancelMfaChallenge() {
    state = state.copyWith(
      phase: AuthPhase.unauthenticated,
      clearPendingToken: true,
      clearTotpSecret: true,
      clearError: true,
    );
  }

  Future<void> unlockWithBiometrics() async {
    final savedToken = state.token;
    if (savedToken == null) {
      state = state.copyWith(phase: AuthPhase.unauthenticated);
      return;
    }
    state = state.copyWith(busy: true, clearError: true);
    final ok = await ref
        .read(biometricServiceProvider)
        .authenticate(
          reason: 'Unlock KawalOps Security Posture Companion',
        );
    if (!ok) {
      state = state.copyWith(
        busy: false,
        errorMessage: 'Biometric authentication canceled or failed.',
      );
      return;
    }
    await _hydrateAuthenticatedSession(
      savedToken,
      biometricEnabled: state.biometricEnabled,
      biometricSupported: state.biometricSupported,
    );
  }

  Future<void> setBiometricEnabled(bool enabled) async {
    final store = ref.read(secureStoreProvider);
    if (enabled && state.biometricSupported) {
      final verified = await ref
          .read(biometricServiceProvider)
          .authenticate(
            reason: 'Confirm biometric lock for KawalOps Companion',
          );
      if (!verified) return;
    }
    await store.writeBiometricEnabled(enabled);
    state = state.copyWith(biometricEnabled: enabled);
  }

  Future<void> switchTenant(String tenantId) async {
    final currentToken = state.token;
    if (currentToken == null) return;
    state = state.copyWith(busy: true, clearError: true);
    try {
      final nextToken = await ref
          .read(apiClientProvider)
          .switchTenant(token: currentToken, tenantId: tenantId);
      await ref.read(secureStoreProvider).writeToken(nextToken);
      await _hydrateAuthenticatedSession(
        nextToken,
        biometricEnabled: state.biometricEnabled,
        biometricSupported: state.biometricSupported,
      );
    } on ApiException catch (e) {
      state = state.copyWith(busy: false, errorMessage: e.message);
    }
  }

  Future<void> logout() async {
    final currentToken = state.token;
    final store = ref.read(secureStoreProvider);
    final api = ref.read(apiClientProvider);
    final fcmToken = state.fcmToken ?? await store.readFcmToken();

    state = state.copyWith(busy: true);
    if (currentToken != null) {
      if (fcmToken != null && fcmToken.isNotEmpty) {
        try {
          await api.revokeMobileDevice(
            token: currentToken,
            deviceToken: fcmToken,
          );
        } catch (_) {}
      }
      try {
        await api.logout(token: currentToken, fcmDeviceToken: fcmToken);
      } catch (_) {}
    }

    await store.clearSessionSecrets();
    state = AuthState(
      phase: AuthPhase.unauthenticated,
      biometricEnabled: state.biometricEnabled,
      biometricSupported: state.biometricSupported,
    );
  }
}

final authProvider = NotifierProvider<AuthController, AuthState>(
  AuthController.new,
);
