import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kawalops_companion/src/app.dart';
import 'package:kawalops_companion/src/models/api_models.dart';
import 'package:kawalops_companion/src/services/api_client.dart';
import 'package:kawalops_companion/src/services/biometric_lock_service.dart';
import 'package:kawalops_companion/src/services/fcm_push_service.dart';
import 'package:kawalops_companion/src/services/secure_session_storage.dart';
import 'package:kawalops_companion/src/state/app_providers.dart';
import 'package:kawalops_companion/src/state/operations_controller.dart';

class InMemorySecureTokenStore implements SecureTokenStore {
  String? token;
  String? apiBaseUrl;
  String? fcmToken;
  bool biometricEnabled = false;
  String? themeMode;

  @override
  Future<String?> readToken() async => token;

  @override
  Future<void> writeToken(String? value) async => token = value;

  @override
  Future<String?> readApiBaseUrl() async => apiBaseUrl;

  @override
  Future<void> writeApiBaseUrl(String baseUrl) async => apiBaseUrl = baseUrl;

  @override
  Future<String?> readFcmToken() async => fcmToken;

  @override
  Future<void> writeFcmToken(String? value) async => fcmToken = value;

  @override
  Future<bool> readBiometricEnabled() async => biometricEnabled;

  @override
  Future<void> writeBiometricEnabled(bool enabled) async =>
      biometricEnabled = enabled;

  @override
  Future<String?> readThemeMode() async => themeMode;

  @override
  Future<void> writeThemeMode(String mode) async => themeMode = mode;

  @override
  Future<void> clearSessionSecrets() async {
    token = null;
    fcmToken = null;
  }
}

class FakeBiometricAuthenticator implements BiometricAuthenticator {
  bool supported = true;
  bool shouldSucceed = true;
  int authenticateCalls = 0;

  @override
  Future<bool> isSupported() async => supported;

  @override
  Future<bool> authenticate({required String reason}) async {
    authenticateCalls += 1;
    return shouldSucceed;
  }
}

class FakePushGateway implements PushNotificationGateway {
  final _refreshCtrl = StreamController<String>.broadcast();
  final _fgCtrl = StreamController<PushDeepLink>.broadcast();
  final _openCtrl = StreamController<PushDeepLink>.broadcast();
  String? tokenToReturn = 'fcm-device-token-android-01';

  @override
  bool get isConfigured => true;

  @override
  Future<String?> initializeAndObtainToken() async => tokenToReturn;

  @override
  Stream<String> get onTokenRefresh => _refreshCtrl.stream;

  @override
  Stream<PushDeepLink> get onForegroundAlert => _fgCtrl.stream;

  @override
  Stream<PushDeepLink> get onNotificationOpened => _openCtrl.stream;

  @override
  Future<PushDeepLink?> getInitialDeepLink() async => null;

  void emitOpenedNotification(PushDeepLink link) {
    _openCtrl.add(link);
  }

  @override
  void dispose() {
    _refreshCtrl.close();
    _fgCtrl.close();
    _openCtrl.close();
  }
}

class FakeKawalOpsApiClient implements KawalOpsApiClient {
  @override
  String baseUrl = 'https://api.kawalops.test';

  @override
  void setBaseUrl(String nextBaseUrl) => baseUrl = nextBaseUrl;

  final registeredFcmTokens = <String>[];
  final revokedFcmTokens = <String>[];
  bool logoutCalled = false;

  Future<SecurityFinding> Function(String findingId, String status)?
  onUpdateFindingStatus;

  final List<SecurityFinding> findings = [
    const SecurityFinding(
      id: 'finding-crit-1',
      assetId: 'asset-srv-1',
      title: 'CVE-2026-9901 OpenSSL TLS buffer validation',
      severity: 'critical',
      status: 'open',
      exposure: 'internet',
      contextualRiskScore: 9.4,
      baseCvss: 8.8,
      fingerprint: 'fp-openssl-9901',
      lastSeenAt: '2026-12-08T00:00:00Z',
    ),
  ];

  @override
  Future<AuthTokenResult> login({
    required String email,
    required String password,
  }) async {
    return const AuthTokenResult(token: 'mfa-challenge-jwt', mfaRequired: true);
  }

  @override
  Future<String> setupTotp({required String token}) async => 'BASE32SECRET';

  @override
  Future<AuthTokenResult> verifyMfa({
    required String token,
    required String code,
  }) async {
    return const AuthTokenResult(
      token: 'verified-session-jwt',
      mfaRequired: false,
    );
  }

  @override
  Future<String> switchTenant({
    required String token,
    required String tenantId,
  }) async => 'switched-tenant-jwt';

  @override
  Future<void> logout({required String token, String? fcmDeviceToken}) async {
    logoutCalled = true;
  }

  @override
  Future<AuthMe> fetchMe({required String token}) async => const AuthMe(
    userId: 'user-1',
    email: 'oncall@kawalops.id',
    activeTenantId: 'tenant-1',
    tenantName: 'PT Nusantara Digital',
    tenantSlug: 'nusantara-sec',
    role: 'owner',
    mfa: true,
    permissions: [
      'organization.read',
      'asset.read',
      'agent.revoke',
      'finding.read',
      'finding.triage',
      'finding.disposition',
    ],
    tenantLocators: ['tenant-1'],
  );

  @override
  Future<MobileProfile> fetchMobileProfile({required String token}) async =>
      const MobileProfile(
        tenantId: 'tenant-1',
        tenantName: 'PT Nusantara Digital',
        tenantSlug: 'nusantara-sec',
        planName: 'Standar',
        subscriptionStatus: 'active',
        isWritable: true,
        agentsUsed: 1,
        agentsLimit: 5,
        aiUsed: 2,
        aiLimit: 75,
        metricsRetentionDays: 30,
      );

  @override
  Future<void> registerMobileDevice({
    required String token,
    required String deviceToken,
    String platform = 'android',
    String? deviceName,
    String? appVersion,
  }) async {
    registeredFcmTokens.add(deviceToken);
  }

  @override
  Future<void> revokeMobileDevice({
    required String token,
    required String deviceToken,
  }) async {
    revokedFcmTokens.add(deviceToken);
  }

  @override
  Future<DashboardKpi> fetchDashboardKpi({required String token}) async =>
      const DashboardKpi(
        securityPostureScore: 84,
        hasData: true,
        countedAssets: 1,
        serversActive: 1,
        serversOffline: 0,
        criticalCount: 1,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
      );

  @override
  Future<List<AssetItem>> fetchAssets({
    required String token,
    String? environment,
  }) async => const [
    AssetItem(
      id: 'asset-srv-1',
      tenantId: 'tenant-1',
      name: 'prod-jkt-api-01',
      identifier: '10.20.1.15',
      assetType: 'server',
      environment: 'Production',
      status: 'active',
      labels: ['production', 'api'],
    ),
  ];

  @override
  Future<ServerTelemetryDetail> fetchAssetTelemetry({
    required String token,
    required String assetId,
  }) async => const ServerTelemetryDetail(
    assetId: 'asset-srv-1',
    name: 'prod-jkt-api-01',
    status: 'active',
    sbomPackageCount: 142,
    lastHeartbeatAt: '2026-12-08T00:00:00Z',
    agentRevoked: false,
    latest: TelemetrySample(
      recordedAt: '2026-12-08T00:00:00Z',
      cpuUsagePct: 42.5,
      ramUsagePct: 68.0,
      diskUsagePct: 51.2,
      loadAvg1m: 1.15,
      servicesHealthy: true,
    ),
    series: [],
  );

  @override
  Future<void> revokeServerAgent({
    required String token,
    required String assetId,
  }) async {}

  @override
  Future<List<SecurityFinding>> fetchFindings({
    required String token,
    String? status,
    String? severity,
  }) async => List<SecurityFinding>.from(findings);

  @override
  Future<SecurityFinding> fetchFindingDetail({
    required String token,
    required String findingId,
  }) async => findings.firstWhere((f) => f.id == findingId);

  @override
  Future<SecurityFinding> updateFindingStatus({
    required String token,
    required String findingId,
    required String status,
    String? reason,
  }) async {
    if (onUpdateFindingStatus != null) {
      return onUpdateFindingStatus!(findingId, status);
    }
    return findings.first.copyWith(status: status, reason: reason);
  }

  @override
  Future<CopilotResult?> getSavedCopilot({
    required String token,
    required String findingId,
    String locale = 'id',
  }) async => null;

  @override
  Future<CopilotResult> generateCopilot({
    required String token,
    required String findingId,
    String locale = 'id',
    bool refresh = false,
  }) async => throw UnimplementedError();
}

void main() {
  test(
    'Google Play compliance: no SharedPreferences, checkout links, or scanner modules',
    () {
      final pubspec = File('pubspec.yaml').readAsStringSync();
      expect(pubspec.contains('shared_preferences'), isFalse);
      expect(pubspec.contains('webview_flutter'), isFalse);
      expect(pubspec.contains('url_launcher'), isFalse);
      expect(pubspec.contains('in_app_purchase'), isFalse);

      final dartFiles = Directory('lib')
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.endsWith('.dart'));

      for (final file in dartFiles) {
        final content = file.readAsStringSync().toLowerCase();
        expect(content.contains('belibayar'), isFalse, reason: file.path);
        expect(content.contains('checkout_url'), isFalse, reason: file.path);
        expect(
          content.contains('/billing/checkout'),
          isFalse,
          reason: file.path,
        );
        expect(
          content.contains('shared_preferences'),
          isFalse,
          reason: file.path,
        );
      }
    },
  );

  testWidgets(
    'MFA login persists JWT to Keystore, registers FCM, and logout clears both',
    (tester) async {
      final store = InMemorySecureTokenStore();
      final api = FakeKawalOpsApiClient();
      final push = FakePushGateway();
      final bio = FakeBiometricAuthenticator();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            secureStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            pushGatewayProvider.overrideWithValue(push),
            biometricServiceProvider.overrideWithValue(bio),
          ],
          child: const KawalOpsCompanionApp(),
        ),
      );
      await tester.pumpAndSettle();

      await tester.enterText(
        find.widgetWithText(TextField, 'Work Email'),
        'oncall@kawalops.id',
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Password'),
        'VeryStrongPass#2026',
      );
      await tester.tap(find.widgetWithText(FilledButton, 'Sign In'));
      await tester.pumpAndSettle();

      expect(
        find.text('Step 2 — Authenticator Verification (MFA)'),
        findsOneWidget,
      );

      await tester.enterText(
        find.widgetWithText(TextField, '6-digit TOTP or recovery code'),
        '654321',
      );
      await tester.tap(find.widgetWithText(FilledButton, 'Verify MFA'));
      await tester.pumpAndSettle();

      expect(store.token, 'verified-session-jwt');
      expect(api.registeredFcmTokens, ['fcm-device-token-android-01']);
      expect(find.text('SECURITY POSTURE SCORE'), findsOneWidget);

      await tester.tap(find.text('Settings'));
      await tester.pumpAndSettle();

      final signOutFinder = find.text('Sign Out & Revoke FCM Token');
      await tester.scrollUntilVisible(signOutFinder, 200);
      await tester.tap(signOutFinder);
      await tester.pumpAndSettle();

      expect(api.revokedFcmTokens, ['fcm-device-token-android-01']);
      expect(api.logoutCalled, isTrue);
      expect(store.token, isNull);
      expect(store.fcmToken, isNull);
    },
  );

  testWidgets(
    'Biometric lock gates stored Keystore session before entering workspace',
    (tester) async {
      final store = InMemorySecureTokenStore()
        ..token = 'existing-keystore-jwt'
        ..biometricEnabled = true;
      final api = FakeKawalOpsApiClient();
      final push = FakePushGateway();
      final bio = FakeBiometricAuthenticator();

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            secureStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            pushGatewayProvider.overrideWithValue(push),
            biometricServiceProvider.overrideWithValue(bio),
          ],
          child: const KawalOpsCompanionApp(),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('Unlock KawalOps Companion'), findsOneWidget);

      await tester.tap(find.text('Unlock'));
      await tester.pumpAndSettle();

      expect(bio.authenticateCalls, 1);
      expect(find.text('SECURITY POSTURE SCORE'), findsOneWidget);
    },
  );

  testWidgets(
    'Optimistic finding triage rolls back with Offline banner & Retry snackbar on failure, and FCM deep-link navigates to server health',
    (tester) async {
      final store = InMemorySecureTokenStore()..token = 'verified-session-jwt';
      final api = FakeKawalOpsApiClient();
      final push = FakePushGateway();
      final bio = FakeBiometricAuthenticator();

      final completer = Completer<SecurityFinding>();
      api.onUpdateFindingStatus = (_, _) => completer.future;

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            secureStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            pushGatewayProvider.overrideWithValue(push),
            biometricServiceProvider.overrideWithValue(bio),
          ],
          child: const KawalOpsCompanionApp(),
        ),
      );
      await tester.pumpAndSettle();

      // Switch to Findings tab
      await tester.tap(find.text('Findings'));
      await tester.pumpAndSettle();
      expect(find.text('open'), findsOneWidget);

      // Tap Resolved quick action -> immediately transitions optimistically (< 50 ms)
      await tester.tap(find.widgetWithText(ActionChip, 'Resolved'));
      await tester.pump();
      expect(find.text('resolved'), findsOneWidget);

      // Reject with network error -> triggers rollback + Retry snackbar + Offline/Reconnecting banner
      completer.completeError(
        const ApiException(
          statusCode: 0,
          code: 'network_unreachable',
          message: 'Network unreachable — operating on offline cache',
          isNetworkError: true,
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('open'), findsOneWidget);
      expect(
        find.text('Reconnecting to KawalOps Control Plane — showing cached data'),
        findsOneWidget,
      );
      expect(find.text('Retry'), findsAtLeastNWidgets(1));

      // Push notification tap deep-links directly to server telemetry
      push.emitOpenedNotification(
        const PushDeepLink(
          kind: 'server_telemetry',
          assetId: 'asset-srv-1',
          title: 'Server Offline',
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('CPU Utilization'), findsOneWidget);
      expect(find.text('42.5%'), findsOneWidget);
    },
  );

  testWidgets(
    'Accepted Risk uses pessimistic confirmation until Backend confirms and is rejected from optimistic path',
    (tester) async {
      final store = InMemorySecureTokenStore()..token = 'verified-session-jwt';
      final api = FakeKawalOpsApiClient();
      final push = FakePushGateway();
      final bio = FakeBiometricAuthenticator();

      final completer = Completer<SecurityFinding>();
      api.onUpdateFindingStatus = (_, status) {
        expect(status, 'accepted_risk');
        return completer.future;
      };

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            secureStoreProvider.overrideWithValue(store),
            apiClientProvider.overrideWithValue(api),
            pushGatewayProvider.overrideWithValue(push),
            biometricServiceProvider.overrideWithValue(bio),
          ],
          child: const KawalOpsCompanionApp(),
        ),
      );
      await tester.pumpAndSettle();

      final container = ProviderScope.containerOf(
        tester.element(find.byType(KawalOpsCompanionApp)),
      );
      await expectLater(
        () => container
            .read(operationsProvider.notifier)
            .triageFindingOptimistic(
              findingId: 'finding-crit-1',
              nextStatus: 'accepted_risk',
            ),
        throwsArgumentError,
      );

      await tester.tap(find.text('Findings'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('CVE-2026-9901 OpenSSL TLS buffer validation'));
      await tester.pumpAndSettle();

      await tester.tap(find.text('Accepted Risk (Authoritative)'));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.widgetWithText(TextField, 'Justification (min. 8 characters)'),
        'Compensating firewall control verified by SecOps',
      );
      await tester.pump();
      await tester.tap(find.widgetWithText(FilledButton, 'Record Accepted Risk'));
      await tester.pump();

      // Pessimistic: dialog remains open and finding status remains 'open' while in flight
      expect(find.text('Confirm Accepted Risk'), findsOneWidget);
      expect(
        container.read(operationsProvider).findings.first.status,
        'open',
      );

      final updated = api.findings.first.copyWith(
        status: 'accepted_risk',
        reason: 'Compensating firewall control verified by SecOps',
      );
      api.findings[0] = updated;
      completer.complete(updated);
      await tester.pumpAndSettle();

      expect(find.text('Confirm Accepted Risk'), findsNothing);
      expect(find.text('accepted risk'), findsOneWidget);
      expect(
        find.text(
          'Disposition reason: Compensating firewall control verified by SecOps',
        ),
        findsOneWidget,
      );
    },
  );
}
