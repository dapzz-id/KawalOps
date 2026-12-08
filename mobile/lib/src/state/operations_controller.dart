import 'dart:async';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../models/api_models.dart';
import '../services/api_client.dart';
import 'app_providers.dart';
import 'auth_controller.dart';

class TriageRollbackEvent {
  const TriageRollbackEvent({
    required this.id,
    required this.findingId,
    required this.attemptedStatus,
    required this.message,
    this.reason,
  });

  final int id;
  final String findingId;
  final String attemptedStatus;
  final String message;
  final String? reason;
}

class OperationsState {
  const OperationsState({
    this.isInitialLoading = true,
    this.isRefreshing = false,
    this.kpi,
    this.profile,
    this.assets = const [],
    this.findings = const [],
    this.externalScans = const [],
    this.mobileScans = const [],
    this.remediations = const [],
    this.reports = const [],
    this.unreadAlerts = 0,
    this.latestAlertBanner,
    this.pendingDeepLink,
    this.rollbackEvent,
    this.lastSyncError,
  });

  final bool isInitialLoading;
  final bool isRefreshing;
  final DashboardKpi? kpi;
  final MobileProfile? profile;
  final List<AssetItem> assets;
  final List<SecurityFinding> findings;
  final List<ExternalScanItem> externalScans;
  final List<MobileScanStatusItem> mobileScans;
  final List<RemediationJobItem> remediations;
  final List<ComplianceReportItem> reports;
  final int unreadAlerts;
  final String? latestAlertBanner;
  final PushDeepLink? pendingDeepLink;
  final TriageRollbackEvent? rollbackEvent;
  final String? lastSyncError;

  OperationsState copyWith({
    bool? isInitialLoading,
    bool? isRefreshing,
    DashboardKpi? kpi,
    MobileProfile? profile,
    List<AssetItem>? assets,
    List<SecurityFinding>? findings,
    List<ExternalScanItem>? externalScans,
    List<MobileScanStatusItem>? mobileScans,
    List<RemediationJobItem>? remediations,
    List<ComplianceReportItem>? reports,
    int? unreadAlerts,
    String? latestAlertBanner,
    bool clearAlertBanner = false,
    PushDeepLink? pendingDeepLink,
    bool clearDeepLink = false,
    TriageRollbackEvent? rollbackEvent,
    bool clearRollbackEvent = false,
    String? lastSyncError,
    bool clearSyncError = false,
  }) {
    return OperationsState(
      isInitialLoading: isInitialLoading ?? this.isInitialLoading,
      isRefreshing: isRefreshing ?? this.isRefreshing,
      kpi: kpi ?? this.kpi,
      profile: profile ?? this.profile,
      assets: assets ?? this.assets,
      findings: findings ?? this.findings,
      externalScans: externalScans ?? this.externalScans,
      mobileScans: mobileScans ?? this.mobileScans,
      remediations: remediations ?? this.remediations,
      reports: reports ?? this.reports,
      unreadAlerts: unreadAlerts ?? this.unreadAlerts,
      latestAlertBanner: clearAlertBanner
          ? null
          : (latestAlertBanner ?? this.latestAlertBanner),
      pendingDeepLink: clearDeepLink
          ? null
          : (pendingDeepLink ?? this.pendingDeepLink),
      rollbackEvent: clearRollbackEvent
          ? null
          : (rollbackEvent ?? this.rollbackEvent),
      lastSyncError: clearSyncError
          ? null
          : (lastSyncError ?? this.lastSyncError),
    );
  }
}

class OperationsController extends Notifier<OperationsState> {
  StreamSubscription<PushDeepLink>? _fgSub;
  StreamSubscription<PushDeepLink>? _openSub;
  int _rollbackSeq = 0;
  bool _disposed = false;

  @override
  OperationsState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _fgSub?.cancel();
      _openSub?.cancel();
    });

    final auth = ref.watch(authProvider);
    if (auth.phase == AuthPhase.authenticated && auth.token != null) {
      Future<void>.microtask(() {
        if (_disposed) return;
        unawaited(_wirePushStreams());
        unawaited(refreshAll(initial: true));
      });
      return const OperationsState(isInitialLoading: true);
    }
    return const OperationsState(isInitialLoading: false);
  }

  Future<void> _wirePushStreams() async {
    final gateway = ref.read(pushGatewayProvider);
    _fgSub ??= gateway.onForegroundAlert.listen((link) {
      state = state.copyWith(
        unreadAlerts: state.unreadAlerts + 1,
        latestAlertBanner: link.title ?? 'Security incident notification',
      );
      unawaited(refreshAll(initial: false));
    });
    _openSub ??= gateway.onNotificationOpened.listen((link) {
      state = state.copyWith(pendingDeepLink: link);
    });
    final initialLink = await gateway.getInitialDeepLink();
    if (initialLink != null) {
      state = state.copyWith(pendingDeepLink: initialLink);
    }
  }

  void consumeDeepLink() {
    if (state.pendingDeepLink != null) {
      state = state.copyWith(clearDeepLink: true);
    }
  }

  void dismissAlertBanner() {
    state = state.copyWith(clearAlertBanner: true);
  }

  void clearRollbackEvent() {
    state = state.copyWith(clearRollbackEvent: true);
  }

  /// Optimistic badge clearing (< 50 ms) with subtle haptic feedback.
  void clearUnreadBadgeOptimistic() {
    try {
      HapticFeedback.lightImpact();
    } catch (_) {}
    state = state.copyWith(unreadAlerts: 0, clearAlertBanner: true);
  }

  Future<void> refreshAll({bool initial = false}) async {
    final token = ref.read(authProvider).token;
    if (token == null) return;
    final api = ref.read(apiClientProvider);

    state = state.copyWith(
      isInitialLoading: initial && state.kpi == null,
      isRefreshing: true,
      clearSyncError: true,
    );

    try {
      final kpiFuture = api.fetchDashboardKpi(token: token);
      final profileFuture = api.fetchMobileProfile(token: token);
      final assetsFuture = api.fetchAssets(token: token);
      final findingsFuture = api.fetchFindings(token: token);
      final extScansFuture = _optionalList(
        () => api.fetchExternalScans(token: token),
      );
      final mobScansFuture = _optionalList(
        () => api.fetchMobileScanStatuses(token: token),
      );
      final remediationsFuture = _optionalList(
        () => api.fetchRemediationJobs(token: token),
      );
      final reportsFuture = _optionalList(
        () => api.fetchComplianceReports(token: token),
      );

      final kpi = await kpiFuture;
      final profile = await profileFuture;
      final assets = await assetsFuture;
      final findings = await findingsFuture;
      final externalScans = await extScansFuture;
      final mobileScans = await mobScansFuture;
      final remediations = await remediationsFuture;
      final reports = await reportsFuture;

      ref.read(connectivityProvider.notifier).markHealthyResponse();
      state = state.copyWith(
        isInitialLoading: false,
        isRefreshing: false,
        kpi: kpi,
        profile: profile,
        assets: assets,
        findings: findings,
        externalScans: externalScans,
        mobileScans: mobileScans,
        remediations: remediations,
        reports: reports,
      );
    } on ApiException catch (e) {
      if (e.isNetworkError) {
        ref.read(connectivityProvider.notifier).markNetworkFailure();
      }
      state = state.copyWith(
        isInitialLoading: false,
        isRefreshing: false,
        lastSyncError: e.message,
      );
    }
  }

  /// OPTIMISTIC UI (< 50 ms) ONLY for non-destructive triage (`open`, `in_progress`, `resolved`, `false_positive`).
  /// Automatically rolls back cached finding list on any server/network error and emits Retry event.
  Future<bool> triageFindingOptimistic({
    required String findingId,
    required String nextStatus,
    String? reason,
  }) async {
    if (nextStatus == 'accepted_risk') {
      throw ArgumentError(
        'accepted_risk must use acceptRiskAuthoritative (pessimistic confirmation).',
      );
    }

    final token = ref.read(authProvider).token;
    if (token == null) return false;

    try {
      HapticFeedback.selectionClick();
    } catch (_) {}

    final snapshot = List<SecurityFinding>.from(state.findings);
    final optimistic = snapshot
        .map(
          (f) => f.id == findingId
              ? f.copyWith(status: nextStatus, reason: reason)
              : f,
        )
        .toList();

    state = state.copyWith(findings: optimistic, clearRollbackEvent: true);

    try {
      final updated = await ref
          .read(apiClientProvider)
          .updateFindingStatus(
            token: token,
            findingId: findingId,
            status: nextStatus,
            reason:
                reason ??
                (nextStatus == 'false_positive'
                    ? 'Marked false positive via KawalOps Mobile'
                    : null),
          );
      ref.read(connectivityProvider.notifier).markHealthyResponse();
      state = state.copyWith(
        findings: state.findings
            .map((f) => f.id == findingId ? updated : f)
            .toList(),
      );
      unawaited(refreshAll(initial: false));
      return true;
    } on ApiException catch (e) {
      if (e.isNetworkError) {
        ref.read(connectivityProvider.notifier).markNetworkFailure();
      }
      try {
        HapticFeedback.vibrate();
      } catch (_) {}

      _rollbackSeq += 1;
      state = state.copyWith(
        findings: snapshot,
        rollbackEvent: TriageRollbackEvent(
          id: _rollbackSeq,
          findingId: findingId,
          attemptedStatus: nextStatus,
          reason: reason,
          message: e.message,
        ),
      );
      return false;
    }
  }

  /// AUTHORITATIVE (PESSIMISTIC) action: Accepted Risk requires server confirmation before updating UI.
  Future<SecurityFinding> acceptRiskAuthoritative({
    required String findingId,
    required String reason,
  }) async {
    final token = ref.read(authProvider).token;
    if (token == null) {
      throw const ApiException(
        statusCode: 401,
        code: 'unauthenticated',
        message: 'Session missing',
      );
    }
    final updated = await ref
        .read(apiClientProvider)
        .updateFindingStatus(
          token: token,
          findingId: findingId,
          status: 'accepted_risk',
          reason: reason.trim(),
        );
    state = state.copyWith(
      findings: state.findings
          .map((f) => f.id == findingId ? updated : f)
          .toList(),
    );
    unawaited(refreshAll(initial: false));
    return updated;
  }

  /// AUTHORITATIVE (PESSIMISTIC) action: Agent mTLS certificate revocation.
  Future<void> revokeAgentAuthoritative(String assetId) async {
    final token = ref.read(authProvider).token;
    if (token == null) {
      throw const ApiException(
        statusCode: 401,
        code: 'unauthenticated',
        message: 'Session missing',
      );
    }
    await ref
        .read(apiClientProvider)
        .revokeServerAgent(token: token, assetId: assetId);
    await refreshAll(initial: false);
  }

  /// AUTHORITATIVE (PESSIMISTIC) action: triggers on-demand external scan ONLY for verified targets.
  Future<ExternalScanItem> triggerVerifiedScanAuthoritative({
    required String assetId,
    String scanScope = 'full',
  }) async {
    final token = ref.read(authProvider).token;
    if (token == null) {
      throw const ApiException(
        statusCode: 401,
        code: 'unauthenticated',
        message: 'Session missing',
      );
    }
    final target = state.assets.where((a) => a.id == assetId).firstOrNull;
    if (target == null || target.status != 'verified') {
      throw const ApiException(
        statusCode: 403,
        code: 'asset_not_verified',
        message: 'Only verified domains or APIs may be scanned from mobile.',
      );
    }
    final run = await ref
        .read(apiClientProvider)
        .triggerVerifiedExternalScan(
          token: token,
          assetId: assetId,
          scanScope: scanScope,
        );
    state = state.copyWith(externalScans: [run, ...state.externalScans]);
    unawaited(refreshAll(initial: false));
    return run;
  }

  /// Downloads ready compliance PDF via short-lived R2 Presigned URL into app temp cache
  /// and launches Android's native PDF chooser (zero webview/browser checkout).
  Future<CachedPdfArtifact> downloadAndOpenCompliancePdf({
    required String reportId,
    required String title,
  }) async {
    final token = ref.read(authProvider).token;
    if (token == null) {
      throw const ApiException(
        statusCode: 401,
        code: 'unauthenticated',
        message: 'Session missing',
      );
    }
    final api = ref.read(apiClientProvider);
    final ticket = await api.fetchReportDownloadTicket(
      token: token,
      reportId: reportId,
    );
    final bytes = await api.downloadPresignedPdfBytes(
      downloadUrl: ticket.downloadUrl,
    );
    final validPdfHeader =
        bytes.length >= 5 &&
        bytes[0] == 0x25 &&
        bytes[1] == 0x50 &&
        bytes[2] == 0x44 &&
        bytes[3] == 0x46 &&
        bytes[4] == 0x2D;
    if (!validPdfHeader) {
      throw const ApiException(
        statusCode: 502,
        code: 'invalid_pdf',
        message: 'Cached artifact lacks valid %PDF- signature',
      );
    }

    return ref
        .read(pdfCacheOpenerProvider)
        .saveAndOpen(reportId: reportId, title: title, bytes: bytes);
  }

  Future<List<T>> _optionalList<T>(Future<List<T>> Function() loader) async {
    try {
      return await loader();
    } on ApiException catch (e) {
      if (e.statusCode == 403 || e.statusCode == 404) {
        return <T>[];
      }
      rethrow;
    }
  }
}

final operationsProvider =
    NotifierProvider<OperationsController, OperationsState>(
      OperationsController.new,
    );
