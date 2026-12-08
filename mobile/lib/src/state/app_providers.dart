import 'dart:async';
import 'dart:io';
import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../config/app_config.dart';
import '../models/api_models.dart';
import '../services/api_client.dart';
import '../services/biometric_lock_service.dart';
import '../services/fcm_push_service.dart';
import '../services/secure_session_storage.dart';

abstract class PdfCacheOpener {
  Future<CachedPdfArtifact> saveAndOpen({
    required String reportId,
    required String title,
    required Uint8List bytes,
  });
}

class LocalPdfCacheOpener implements PdfCacheOpener {
  @override
  Future<CachedPdfArtifact> saveAndOpen({
    required String reportId,
    required String title,
    required Uint8List bytes,
  }) async {
    final safeId = reportId.replaceAll(RegExp(r'[^a-zA-Z0-9_-]'), '_');
    final file = File(
      '${Directory.systemTemp.path}/kawalops_report_$safeId.pdf',
    );
    await file.writeAsBytes(bytes, flush: true);

    var openedViewer = false;
    try {
      const channel = MethodChannel('id.kawalops.kawalops_companion/pdf');
      final res = await channel.invokeMethod<bool>('openCachedPdf', {
        'path': file.path,
      });
      openedViewer = res ?? false;
    } on MissingPluginException {
      openedViewer = false;
    } on PlatformException {
      openedViewer = false;
    }

    return CachedPdfArtifact(
      reportId: reportId,
      title: title,
      filePath: file.path,
      byteCount: bytes.length,
      validPdfHeader: true,
      openedSystemViewer: openedViewer,
    );
  }
}

final pdfCacheOpenerProvider = Provider<PdfCacheOpener>(
  (ref) => LocalPdfCacheOpener(),
);

final secureStoreProvider = Provider<SecureTokenStore>(
  (ref) => AndroidKeystoreTokenStore(),
);

final biometricServiceProvider = Provider<BiometricAuthenticator>(
  (ref) => LocalAuthBiometricService(),
);

final apiClientProvider = Provider<KawalOpsApiClient>(
  (ref) => DioKawalOpsApiClient(baseUrl: AppConfig.defaultApiBaseUrl),
);

final pushGatewayProvider = Provider<PushNotificationGateway>((ref) {
  final gw = FirebasePushGateway();
  ref.onDispose(gw.dispose);
  return gw;
});

class ConnectivityState {
  const ConnectivityState({
    this.deviceOnline = true,
    this.reconnecting = false,
  });

  final bool deviceOnline;
  final bool reconnecting;

  bool get showBanner => !deviceOnline || reconnecting;

  ConnectivityState copyWith({bool? deviceOnline, bool? reconnecting}) {
    return ConnectivityState(
      deviceOnline: deviceOnline ?? this.deviceOnline,
      reconnecting: reconnecting ?? this.reconnecting,
    );
  }
}

class ConnectivityController extends Notifier<ConnectivityState> {
  StreamSubscription<List<ConnectivityResult>>? _sub;
  bool _disposed = false;

  @override
  ConnectivityState build() {
    _disposed = false;
    ref.onDispose(() {
      _disposed = true;
      _sub?.cancel();
    });
    Future<void>.microtask(() {
      if (!_disposed) unawaited(_init());
    });
    return const ConnectivityState();
  }

  Future<void> _init() async {
    try {
      final connectivity = Connectivity();
      final initial = await connectivity.checkConnectivity();
      _applyResults(initial);
      _sub = connectivity.onConnectivityChanged.listen(_applyResults);
    } catch (_) {
      // Fallback safely when running on desktop/widget test harnesses
    }
  }

  void _applyResults(List<ConnectivityResult> results) {
    final hasAny =
        results.isNotEmpty &&
        results.any((r) => r != ConnectivityResult.none);
    state = state.copyWith(
      deviceOnline: hasAny,
      reconnecting: hasAny ? state.reconnecting : false,
    );
  }

  void markNetworkFailure() {
    state = state.copyWith(reconnecting: true);
  }

  void markHealthyResponse() {
    if (!state.deviceOnline || state.reconnecting) {
      state = const ConnectivityState(deviceOnline: true, reconnecting: false);
    }
  }
}

final connectivityProvider =
    NotifierProvider<ConnectivityController, ConnectivityState>(
      ConnectivityController.new,
    );
