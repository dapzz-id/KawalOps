import 'dart:typed_data';

import 'package:dio/dio.dart';
import '../config/app_config.dart';
import '../models/api_models.dart';

class ApiException implements Exception {
  const ApiException({
    required this.statusCode,
    required this.code,
    required this.message,
    this.isNetworkError = false,
  });

  final int statusCode;
  final String code;
  final String message;
  final bool isNetworkError;

  @override
  String toString() => '$code ($statusCode): $message';
}

/// Companion REST client contract.
/// Deliberately excludes billing/checkout and local scanner endpoints for Google Play compliance.
abstract class KawalOpsApiClient {
  String get baseUrl;
  void setBaseUrl(String nextBaseUrl);

  Future<AuthTokenResult> login({
    required String email,
    required String password,
  });

  Future<String> setupTotp({required String token});

  Future<AuthTokenResult> verifyMfa({
    required String token,
    required String code,
  });

  Future<String> switchTenant({
    required String token,
    required String tenantId,
  });

  Future<void> logout({required String token, String? fcmDeviceToken});

  Future<AuthMe> fetchMe({required String token});

  Future<MobileProfile> fetchMobileProfile({required String token});

  Future<void> registerMobileDevice({
    required String token,
    required String deviceToken,
    String platform = 'android',
    String? deviceName,
    String? appVersion,
  });

  Future<void> revokeMobileDevice({
    required String token,
    required String deviceToken,
  });

  Future<DashboardKpi> fetchDashboardKpi({required String token});

  Future<List<AssetItem>> fetchAssets({
    required String token,
    String? environment,
  });

  Future<ServerTelemetryDetail> fetchAssetTelemetry({
    required String token,
    required String assetId,
  });

  Future<void> revokeServerAgent({
    required String token,
    required String assetId,
  });

  Future<List<SecurityFinding>> fetchFindings({
    required String token,
    String? status,
    String? severity,
  });

  Future<SecurityFinding> fetchFindingDetail({
    required String token,
    required String findingId,
  });

  Future<SecurityFinding> updateFindingStatus({
    required String token,
    required String findingId,
    required String status,
    String? reason,
  });

  Future<CopilotResult?> getSavedCopilot({
    required String token,
    required String findingId,
    String locale = 'id',
  });

  Future<CopilotResult> generateCopilot({
    required String token,
    required String findingId,
    String locale = 'id',
    bool refresh = false,
  });

  // Phase 2 Companion Endpoints (Zero local scanner, zero checkout/payment)
  Future<List<ExternalScanItem>> fetchExternalScans({required String token});

  Future<ExternalScanItem> triggerVerifiedExternalScan({
    required String token,
    required String assetId,
    String scanScope = 'full',
  });

  Future<List<MobileScanStatusItem>> fetchMobileScanStatuses({
    required String token,
  });

  Future<List<RemediationJobItem>> fetchRemediationJobs({
    required String token,
  });

  Future<List<ComplianceReportItem>> fetchComplianceReports({
    required String token,
  });

  Future<ReportDownloadTicket> fetchReportDownloadTicket({
    required String token,
    required String reportId,
  });

  Future<Uint8List> downloadPresignedPdfBytes({required String downloadUrl});
}

class DioKawalOpsApiClient implements KawalOpsApiClient {
  DioKawalOpsApiClient({required String baseUrl, Dio? dio})
    : _baseUrl = _normalizeBaseUrl(baseUrl),
      _dio =
          dio ??
          Dio(
            BaseOptions(
              connectTimeout: const Duration(seconds: 10),
              receiveTimeout: const Duration(seconds: 20),
              sendTimeout: const Duration(seconds: 10),
            ),
          );

  String _baseUrl;
  final Dio _dio;

  static String _normalizeBaseUrl(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return AppConfig.defaultApiBaseUrl;
    return trimmed.endsWith('/')
        ? trimmed.substring(0, trimmed.length - 1)
        : trimmed;
  }

  @override
  String get baseUrl => _baseUrl;

  @override
  void setBaseUrl(String nextBaseUrl) {
    _baseUrl = _normalizeBaseUrl(nextBaseUrl);
  }

  Options _authOptions(String? token) => Options(
    headers: <String, String>{
      'X-KawalOps-Client': 'android',
      'Accept': 'application/json',
      if (token != null && token.isNotEmpty) 'Authorization': 'Bearer $token',
    },
  );

  Future<T> _request<T>(
    String method,
    String path, {
    String? token,
    Object? data,
    Map<String, dynamic>? queryParameters,
    required T Function(dynamic payload) parser,
  }) async {
    try {
      final response = await _dio.request<dynamic>(
        '$_baseUrl$path',
        data: data,
        queryParameters: queryParameters,
        options: _authOptions(token).copyWith(method: method),
      );
      final body = response.data;
      if (body is! Map<String, dynamic>) {
        throw ApiException(
          statusCode: response.statusCode ?? 500,
          code: 'invalid_envelope',
          message: 'Unexpected response format from server',
        );
      }
      if (body['success'] != true) {
        final err = body['error'] as Map<String, dynamic>?;
        throw ApiException(
          statusCode: response.statusCode ?? 400,
          code: (err?['code'] as String?) ?? 'request_failed',
          message:
              (err?['message'] as String?) ??
              'Server rejected request (${response.statusCode})',
        );
      }
      return parser(body['data']);
    } on DioException catch (e) {
      final status = e.response?.statusCode ?? 0;
      final body = e.response?.data;
      if (body is Map<String, dynamic>) {
        final err = body['error'] as Map<String, dynamic>?;
        throw ApiException(
          statusCode: status,
          code: (err?['code'] as String?) ?? 'http_$status',
          message:
              (err?['message'] as String?) ??
              e.message ??
              'Server returned HTTP $status',
        );
      }
      final networkIssue =
          e.type == DioExceptionType.connectionError ||
          e.type == DioExceptionType.connectionTimeout ||
          e.type == DioExceptionType.receiveTimeout ||
          e.type == DioExceptionType.sendTimeout;
      throw ApiException(
        statusCode: status,
        code: networkIssue ? 'network_unreachable' : 'dio_error',
        message: networkIssue
            ? 'Network unreachable — operating on offline cache'
            : (e.message ?? 'Connection error'),
        isNetworkError: networkIssue,
      );
    }
  }

  @override
  Future<AuthTokenResult> login({
    required String email,
    required String password,
  }) => _request(
    'POST',
    '/api/v1/auth/login',
    data: {'email': email.trim(), 'password': password},
    parser: (d) => AuthTokenResult.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<String> setupTotp({required String token}) => _request(
    'POST',
    '/api/v1/auth/mfa/setup',
    token: token,
    data: const <String, dynamic>{},
    parser: (d) => ((d as Map<String, dynamic>)['totp_secret'] as String?) ?? '',
  );

  @override
  Future<AuthTokenResult> verifyMfa({
    required String token,
    required String code,
  }) => _request(
    'POST',
    '/api/v1/auth/mfa/verify',
    token: token,
    data: {'code': code.trim()},
    parser: (d) => AuthTokenResult.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<String> switchTenant({
    required String token,
    required String tenantId,
  }) => _request(
    'POST',
    '/api/v1/auth/switch-tenant',
    token: token,
    data: {'tenant_id': tenantId},
    parser: (d) => ((d as Map<String, dynamic>)['token'] as String?) ?? '',
  );

  @override
  Future<void> logout({required String token, String? fcmDeviceToken}) =>
      _request(
        'POST',
        '/api/v1/auth/logout',
        token: token,
        data: <String, dynamic>{
          if (fcmDeviceToken != null && fcmDeviceToken.isNotEmpty)
            'device_token': fcmDeviceToken,
        },
        parser: (_) {},
      );

  @override
  Future<AuthMe> fetchMe({required String token}) => _request(
    'GET',
    '/api/v1/auth/me',
    token: token,
    parser: (d) => AuthMe.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<MobileProfile> fetchMobileProfile({required String token}) => _request(
    'GET',
    '/api/v1/mobile/profile',
    token: token,
    parser: (d) => MobileProfile.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<void> registerMobileDevice({
    required String token,
    required String deviceToken,
    String platform = 'android',
    String? deviceName,
    String? appVersion,
  }) => _request(
    'POST',
    '/api/v1/mobile/devices',
    token: token,
    data: <String, dynamic>{
      'device_token': deviceToken,
      'platform': platform,
      'device_name': ?deviceName,
      'app_version': ?appVersion,
    },
    parser: (_) {},
  );

  @override
  Future<void> revokeMobileDevice({
    required String token,
    required String deviceToken,
  }) => _request(
    'POST',
    '/api/v1/mobile/devices/revoke',
    token: token,
    data: {'device_token': deviceToken},
    parser: (_) {},
  );

  @override
  Future<DashboardKpi> fetchDashboardKpi({required String token}) => _request(
    'GET',
    '/api/v1/dashboard/kpi',
    token: token,
    parser: (d) => DashboardKpi.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<List<AssetItem>> fetchAssets({
    required String token,
    String? environment,
  }) => _request(
    'GET',
    '/api/v1/assets',
    token: token,
    queryParameters: environment != null ? {'environment': environment} : null,
    parser: (d) => (d as List<dynamic>)
        .whereType<Map<String, dynamic>>()
        .map(AssetItem.fromJson)
        .toList(),
  );

  @override
  Future<ServerTelemetryDetail> fetchAssetTelemetry({
    required String token,
    required String assetId,
  }) => _request(
    'GET',
    '/api/v1/assets/$assetId/telemetry',
    token: token,
    parser: (d) => ServerTelemetryDetail.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<void> revokeServerAgent({
    required String token,
    required String assetId,
  }) => _request(
    'POST',
    '/api/v1/assets/$assetId/agent/revoke',
    token: token,
    data: const <String, dynamic>{},
    parser: (_) {},
  );

  @override
  Future<List<SecurityFinding>> fetchFindings({
    required String token,
    String? status,
    String? severity,
  }) => _request(
    'GET',
    '/api/v1/findings',
    token: token,
    queryParameters: <String, dynamic>{
      'status': ?status,
      'severity': ?severity,
    },
    parser: (d) => (d as List<dynamic>)
        .whereType<Map<String, dynamic>>()
        .map(SecurityFinding.fromJson)
        .toList(),
  );

  @override
  Future<SecurityFinding> fetchFindingDetail({
    required String token,
    required String findingId,
  }) => _request(
    'GET',
    '/api/v1/findings/$findingId',
    token: token,
    parser: (d) => SecurityFinding.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<SecurityFinding> updateFindingStatus({
    required String token,
    required String findingId,
    required String status,
    String? reason,
  }) => _request(
    'PATCH',
    '/api/v1/findings/$findingId/status',
    token: token,
    data: <String, dynamic>{
      'status': status,
      if (reason != null && reason.isNotEmpty) 'reason': reason,
    },
    parser: (d) => SecurityFinding.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<CopilotResult?> getSavedCopilot({
    required String token,
    required String findingId,
    String locale = 'id',
  }) async {
    try {
      return await _request(
        'GET',
        '/api/v1/findings/$findingId/copilot',
        token: token,
        queryParameters: {'locale': locale},
        parser: (d) => CopilotResult.fromJson(d as Map<String, dynamic>),
      );
    } on ApiException catch (e) {
      if (e.statusCode == 404) return null;
      rethrow;
    }
  }

  @override
  Future<CopilotResult> generateCopilot({
    required String token,
    required String findingId,
    String locale = 'id',
    bool refresh = false,
  }) => _request(
    'POST',
    '/api/v1/findings/$findingId/copilot',
    token: token,
    data: {'locale': locale, 'refresh': refresh},
    parser: (d) => CopilotResult.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<List<ExternalScanItem>> fetchExternalScans({required String token}) =>
      _request(
        'GET',
        '/api/v1/external-scans',
        token: token,
        parser: (d) => (d as List<dynamic>)
            .whereType<Map<String, dynamic>>()
            .map(ExternalScanItem.fromJson)
            .toList(),
      );

  @override
  Future<ExternalScanItem> triggerVerifiedExternalScan({
    required String token,
    required String assetId,
    String scanScope = 'full',
  }) => _request(
    'POST',
    '/api/v1/external-scans',
    token: token,
    data: {'asset_id': assetId, 'scan_scope': scanScope},
    parser: (d) => ExternalScanItem.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<List<MobileScanStatusItem>> fetchMobileScanStatuses({
    required String token,
  }) => _request(
    'GET',
    '/api/v1/mobile-scans',
    token: token,
    parser: (d) => (d as List<dynamic>)
        .whereType<Map<String, dynamic>>()
        .map(MobileScanStatusItem.fromJson)
        .toList(),
  );

  @override
  Future<List<RemediationJobItem>> fetchRemediationJobs({
    required String token,
  }) => _request(
    'GET',
    '/api/v1/remediations',
    token: token,
    parser: (d) => (d as List<dynamic>)
        .whereType<Map<String, dynamic>>()
        .map(RemediationJobItem.fromJson)
        .toList(),
  );

  @override
  Future<List<ComplianceReportItem>> fetchComplianceReports({
    required String token,
  }) => _request(
    'GET',
    '/api/v1/reports',
    token: token,
    parser: (d) => (d as List<dynamic>)
        .whereType<Map<String, dynamic>>()
        .map(ComplianceReportItem.fromJson)
        .toList(),
  );

  @override
  Future<ReportDownloadTicket> fetchReportDownloadTicket({
    required String token,
    required String reportId,
  }) => _request(
    'GET',
    '/api/v1/reports/$reportId/download',
    token: token,
    parser: (d) => ReportDownloadTicket.fromJson(d as Map<String, dynamic>),
  );

  @override
  Future<Uint8List> downloadPresignedPdfBytes({
    required String downloadUrl,
  }) async {
    try {
      final resp = await _dio.get<List<int>>(
        downloadUrl,
        options: Options(responseType: ResponseType.bytes),
      );
      final bytes = Uint8List.fromList(resp.data ?? const []);
      if (bytes.length < 5 ||
          String.fromCharCodes(bytes.sublist(0, 5)) != '%PDF-') {
        throw const ApiException(
          statusCode: 502,
          code: 'invalid_pdf',
          message: 'Downloaded R2 object is not a valid PDF document',
        );
      }
      return bytes;
    } on ApiException {
      rethrow;
    } on DioException catch (e) {
      throw ApiException(
        statusCode: e.response?.statusCode ?? 0,
        code: 'pdf_download_failed',
        message: e.message ?? 'Unable to download compliance PDF from R2',
        isNetworkError: true,
      );
    }
  }
}
