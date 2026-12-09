class AuthTokenResult {
  const AuthTokenResult({
    required this.token,
    required this.mfaRequired,
    this.mfaStep,
    this.recoveryCodes = const [],
  });

  final String token;
  final bool mfaRequired;
  final String? mfaStep;
  final List<String> recoveryCodes;

  factory AuthTokenResult.fromJson(Map<String, dynamic> json) {
    final codes = (json['recovery_codes'] as List<dynamic>? ?? [])
        .whereType<String>()
        .toList();
    return AuthTokenResult(
      token: (json['token'] as String?) ?? '',
      mfaRequired: (json['mfa_required'] as bool?) ?? false,
      mfaStep: json['mfa_step'] as String?,
      recoveryCodes: codes,
    );
  }
}

class AuthMe {
  const AuthMe({
    required this.userId,
    required this.email,
    required this.activeTenantId,
    required this.tenantName,
    required this.tenantSlug,
    required this.role,
    required this.mfa,
    required this.permissions,
    required this.tenantLocators,
  });

  final String userId;
  final String email;
  final String activeTenantId;
  final String tenantName;
  final String tenantSlug;
  final String role;
  final bool mfa;
  final List<String> permissions;
  final List<String> tenantLocators;

  bool hasPermission(String permission) => permissions.contains(permission);

  factory AuthMe.fromJson(Map<String, dynamic> json) {
    return AuthMe(
      userId: (json['user_id'] as String?) ?? '',
      email: (json['email'] as String?) ?? '',
      activeTenantId: (json['active_tenant_id'] as String?) ?? '',
      tenantName: (json['tenant_name'] as String?) ?? 'Workspace',
      tenantSlug: (json['tenant_slug'] as String?) ?? '',
      role: (json['role'] as String?) ?? 'read_only_auditor',
      mfa: (json['mfa'] as bool?) ?? false,
      permissions: (json['permissions'] as List<dynamic>? ?? [])
          .whereType<String>()
          .toList(),
      tenantLocators: (json['tenant_locators'] as List<dynamic>? ?? [])
          .whereType<String>()
          .toList(),
    );
  }
}

class MobileProfile {
  const MobileProfile({
    required this.tenantId,
    required this.tenantName,
    required this.tenantSlug,
    required this.planName,
    this.planCode,
    required this.subscriptionStatus,
    required this.isWritable,
    required this.agentsUsed,
    required this.agentsLimit,
    required this.aiUsed,
    required this.aiLimit,
    required this.metricsRetentionDays,
  });

  final String tenantId;
  final String tenantName;
  final String tenantSlug;
  final String planName;
  final String? planCode;
  final String subscriptionStatus;
  final bool isWritable;
  final int agentsUsed;
  final int? agentsLimit;
  final int aiUsed;
  final int? aiLimit;
  final int metricsRetentionDays;

  factory MobileProfile.fromJson(Map<String, dynamic> json) {
    final sub = (json['subscription'] as Map<String, dynamic>?) ?? {};
    final quotas = (json['quotas'] as Map<String, dynamic>?) ?? {};
    final agents = (quotas['server_agents'] as Map<String, dynamic>?) ?? {};
    final ai = (quotas['ai_queries_monthly'] as Map<String, dynamic>?) ?? {};
    return MobileProfile(
      tenantId: (json['tenant_id'] as String?) ?? '',
      tenantName: (json['tenant_name'] as String?) ?? '',
      tenantSlug: (json['tenant_slug'] as String?) ?? '',
      planName: (sub['plan_name'] as String?) ?? 'Trial',
      planCode: sub['plan_code'] as String?,
      subscriptionStatus: (sub['status'] as String?) ?? 'trial',
      isWritable: (sub['is_writable'] as bool?) ?? true,
      agentsUsed: (agents['used'] as num?)?.toInt() ?? 0,
      agentsLimit: (agents['limit'] as num?)?.toInt(),
      aiUsed: (ai['used'] as num?)?.toInt() ?? 0,
      aiLimit: (ai['limit'] as num?)?.toInt(),
      metricsRetentionDays:
          (quotas['metrics_retention_days'] as num?)?.toInt() ?? 7,
    );
  }
}

class DashboardKpi {
  const DashboardKpi({
    required this.securityPostureScore,
    required this.hasData,
    required this.countedAssets,
    required this.serversActive,
    required this.serversOffline,
    required this.criticalCount,
    required this.highCount,
    required this.mediumCount,
    required this.lowCount,
  });

  final int securityPostureScore;
  final bool hasData;
  final int countedAssets;
  final int serversActive;
  final int serversOffline;
  final int criticalCount;
  final int highCount;
  final int mediumCount;
  final int lowCount;

  factory DashboardKpi.empty() => const DashboardKpi(
    securityPostureScore: 0,
    hasData: false,
    countedAssets: 0,
    serversActive: 0,
    serversOffline: 0,
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    lowCount: 0,
  );

  factory DashboardKpi.fromJson(Map<String, dynamic> json) {
    final servers = (json['servers'] as Map<String, dynamic>?) ?? {};
    final findings = (json['findings'] as Map<String, dynamic>?) ?? {};
    return DashboardKpi(
      securityPostureScore:
          (json['security_posture_score'] as num?)?.toInt() ?? 0,
      hasData: (json['has_data'] as bool?) ?? false,
      countedAssets: (json['counted_assets'] as num?)?.toInt() ?? 0,
      serversActive: (servers['active'] as num?)?.toInt() ?? 0,
      serversOffline: (servers['offline'] as num?)?.toInt() ?? 0,
      criticalCount: (findings['critical'] as num?)?.toInt() ?? 0,
      highCount: (findings['high'] as num?)?.toInt() ?? 0,
      mediumCount: (findings['medium'] as num?)?.toInt() ?? 0,
      lowCount: (findings['low'] as num?)?.toInt() ?? 0,
    );
  }
}

class AssetItem {
  const AssetItem({
    required this.id,
    required this.tenantId,
    required this.name,
    required this.identifier,
    required this.assetType,
    required this.environment,
    required this.status,
    required this.labels,
  });

  final String id;
  final String tenantId;
  final String name;
  final String identifier;
  final String assetType;
  final String environment;
  final String status;
  final List<String> labels;

  factory AssetItem.fromJson(Map<String, dynamic> json) {
    return AssetItem(
      id: (json['id'] as String?) ?? '',
      tenantId: (json['tenant_id'] as String?) ?? '',
      name: (json['name'] as String?) ?? '',
      identifier: (json['identifier'] as String?) ?? '',
      assetType: (json['asset_type'] as String?) ?? 'server',
      environment: (json['environment'] as String?) ?? 'Production',
      status:
          (json['status'] as String?) ??
          (json['verification_status'] as String?) ??
          'registered',
      labels: (json['labels'] as List<dynamic>? ?? [])
          .whereType<String>()
          .toList(),
    );
  }
}

class TelemetrySample {
  const TelemetrySample({
    required this.recordedAt,
    required this.cpuUsagePct,
    required this.ramUsagePct,
    required this.diskUsagePct,
    required this.loadAvg1m,
    required this.servicesHealthy,
  });

  final String recordedAt;
  final double cpuUsagePct;
  final double ramUsagePct;
  final double diskUsagePct;
  final double loadAvg1m;
  final bool servicesHealthy;

  factory TelemetrySample.fromJson(Map<String, dynamic> json) {
    return TelemetrySample(
      recordedAt: (json['recorded_at'] as String?) ?? '',
      cpuUsagePct: (json['cpu_usage_pct'] as num?)?.toDouble() ?? 0,
      ramUsagePct: (json['ram_usage_pct'] as num?)?.toDouble() ?? 0,
      diskUsagePct: (json['disk_usage_pct'] as num?)?.toDouble() ?? 0,
      loadAvg1m: (json['load_avg_1m'] as num?)?.toDouble() ?? 0,
      servicesHealthy: (json['services_healthy'] as bool?) ?? true,
    );
  }
}

class ServerTelemetryDetail {
  const ServerTelemetryDetail({
    required this.assetId,
    required this.name,
    required this.status,
    required this.sbomPackageCount,
    required this.lastHeartbeatAt,
    required this.agentRevoked,
    this.remediationMode = 'readonly',
    required this.latest,
    required this.series,
  });

  final String assetId;
  final String name;
  final String status;
  final int sbomPackageCount;
  final String? lastHeartbeatAt;
  final bool agentRevoked;
  final String remediationMode;
  final TelemetrySample? latest;
  final List<TelemetrySample> series;

  factory ServerTelemetryDetail.fromJson(Map<String, dynamic> json) {
    final agent = json['agent'] as Map<String, dynamic>?;
    final latestMap = json['latest'] as Map<String, dynamic>?;
    final rawSeries = (json['series'] as List<dynamic>? ?? []);
    return ServerTelemetryDetail(
      assetId: (json['asset_id'] as String?) ?? '',
      name: (json['name'] as String?) ?? '',
      status: (json['status'] as String?) ?? 'unknown',
      sbomPackageCount: (json['sbom_package_count'] as num?)?.toInt() ?? 0,
      lastHeartbeatAt: agent?['last_heartbeat_at'] as String?,
      agentRevoked: agent?['revoked_at'] != null,
      remediationMode: (agent?['remediation_mode'] as String?) ?? 'readonly',
      latest: latestMap != null ? TelemetrySample.fromJson(latestMap) : null,
      series: rawSeries
          .whereType<Map<String, dynamic>>()
          .map(TelemetrySample.fromJson)
          .toList(),
    );
  }
}

class SecurityFinding {
  const SecurityFinding({
    required this.id,
    required this.assetId,
    required this.title,
    required this.severity,
    required this.status,
    required this.exposure,
    required this.contextualRiskScore,
    required this.baseCvss,
    required this.fingerprint,
    required this.lastSeenAt,
    this.reason,
  });

  final String id;
  final String assetId;
  final String title;
  final String severity;
  final String status;
  final String exposure;
  final double contextualRiskScore;
  final double? baseCvss;
  final String fingerprint;
  final String lastSeenAt;
  final String? reason;

  SecurityFinding copyWith({String? status, String? reason}) {
    return SecurityFinding(
      id: id,
      assetId: assetId,
      title: title,
      severity: severity,
      status: status ?? this.status,
      exposure: exposure,
      contextualRiskScore: contextualRiskScore,
      baseCvss: baseCvss,
      fingerprint: fingerprint,
      lastSeenAt: lastSeenAt,
      reason: reason ?? this.reason,
    );
  }

  factory SecurityFinding.fromJson(Map<String, dynamic> json) {
    return SecurityFinding(
      id: (json['id'] as String?) ?? '',
      assetId: (json['asset_id'] as String?) ?? '',
      title: (json['title'] as String?) ?? '',
      severity: (json['severity'] as String?) ?? 'medium',
      status: (json['status'] as String?) ?? 'open',
      exposure: (json['exposure'] as String?) ?? 'internal',
      contextualRiskScore:
          (json['contextual_risk_score'] as num?)?.toDouble() ?? 0.0,
      baseCvss: (json['base_cvss'] as num?)?.toDouble(),
      fingerprint: (json['fingerprint'] as String?) ?? '',
      lastSeenAt: (json['last_seen_at'] as String?) ?? '',
      reason: json['reason'] as String?,
    );
  }
}

class CopilotResult {
  const CopilotResult({
    required this.findingId,
    required this.locale,
    required this.provider,
    required this.modelName,
    required this.cacheHit,
    required this.isFallback,
    required this.summary,
    required this.priorityReason,
    required this.impactAnalysis,
    required this.remediationSteps,
    required this.configSnippet,
    required this.verificationHint,
    this.referencePlaybookId,
  });

  final String findingId;
  final String locale;
  final String provider;
  final String modelName;
  final bool cacheHit;
  final bool isFallback;
  final String summary;
  final String priorityReason;
  final String impactAnalysis;
  final List<String> remediationSteps;
  final String? configSnippet;
  final String verificationHint;
  final String? referencePlaybookId;

  factory CopilotResult.fromJson(Map<String, dynamic> json) {
    final g = (json['guidance'] as Map<String, dynamic>?) ?? {};
    return CopilotResult(
      findingId: (json['finding_id'] as String?) ?? '',
      locale: (json['locale'] as String?) ?? 'id',
      provider: (json['provider'] as String?) ?? 'gemini',
      modelName: (json['model_name'] as String?) ?? 'gemini-2.5-flash',
      cacheHit: (json['cache_hit'] as bool?) ?? false,
      isFallback: (json['is_fallback'] as bool?) ?? false,
      summary: (g['summary'] as String?) ?? '',
      priorityReason: (g['priority_reason'] as String?) ?? '',
      impactAnalysis: (g['impact_analysis'] as String?) ?? '',
      remediationSteps: (g['remediation_steps'] as List<dynamic>? ?? [])
          .whereType<String>()
          .toList(),
      configSnippet: g['config_or_patch_snippet'] as String?,
      verificationHint: (g['manual_verification_hint'] as String?) ?? '',
      referencePlaybookId: g['reference_playbook_id'] as String?,
    );
  }
}

class PushDeepLink {
  const PushDeepLink({
    required this.kind,
    this.assetId,
    this.findingId,
    this.title,
    this.body,
  });

  /// `server_telemetry`, `finding_detail`, or `alerts`.
  final String kind;
  final String? assetId;
  final String? findingId;
  final String? title;
  final String? body;

  static PushDeepLink? fromNotificationData(
    Map<String, dynamic> data, {
    String? title,
    String? body,
  }) {
    final assetId = (data['asset_id'] as String?)?.trim();
    final findingId = (data['finding_id'] as String?)?.trim();
    final extScanId = (data['external_scan_id'] as String?)?.trim();
    final remJobId = (data['remediation_job_id'] as String?)?.trim();
    final reportId = (data['report_id'] as String?)?.trim();
    final eventType = (data['event_type'] as String?)?.trim() ?? '';

    if (extScanId != null && extScanId.isNotEmpty ||
        remJobId != null && remJobId.isNotEmpty ||
        reportId != null && reportId.isNotEmpty ||
        eventType.startsWith('external_scan.') ||
        eventType.startsWith('mobile_scan.') ||
        eventType.startsWith('remediation.') ||
        eventType.startsWith('report.')) {
      return PushDeepLink(
        kind: 'phase2_ops',
        assetId: assetId,
        title: title,
        body: body,
      );
    }

    if (findingId != null && findingId.isNotEmpty) {
      return PushDeepLink(
        kind: 'finding_detail',
        findingId: findingId,
        assetId: assetId,
        title: title,
        body: body,
      );
    }
    if (assetId != null && assetId.isNotEmpty) {
      return PushDeepLink(
        kind: 'server_telemetry',
        assetId: assetId,
        title: title,
        body: body,
      );
    }
    if (eventType.isNotEmpty || title != null) {
      return PushDeepLink(kind: 'alerts', title: title, body: body);
    }
    return null;
  }
}

class ExternalScanItem {
  const ExternalScanItem({
    required this.id,
    required this.assetId,
    required this.scanScope,
    required this.stage,
    required this.status,
    required this.tierPriority,
    required this.findingsCreated,
    required this.findingsUpdated,
    this.lastError,
    required this.createdAt,
  });

  final String id;
  final String assetId;
  final String scanScope;
  final String stage;
  final String status;
  final int tierPriority;
  final int findingsCreated;
  final int findingsUpdated;
  final String? lastError;
  final String createdAt;

  factory ExternalScanItem.fromJson(Map<String, dynamic> json) {
    return ExternalScanItem(
      id: (json['id'] as String?) ?? '',
      assetId: (json['asset_id'] as String?) ?? '',
      scanScope: (json['scan_scope'] as String?) ?? 'full',
      stage: (json['stage'] as String?) ?? 'queued',
      status: (json['status'] as String?) ?? 'pending',
      tierPriority: (json['tier_priority'] as num?)?.toInt() ?? 10,
      findingsCreated: (json['findings_created'] as num?)?.toInt() ?? 0,
      findingsUpdated: (json['findings_updated'] as num?)?.toInt() ?? 0,
      lastError: json['last_error'] as String?,
      createdAt: (json['created_at'] as String?) ?? '',
    );
  }
}

class MobileScanStatusItem {
  const MobileScanStatusItem({
    required this.id,
    required this.assetId,
    required this.platform,
    required this.fileName,
    required this.status,
    this.packageIdentifier,
    required this.findingsCreated,
    this.purgedAt,
    this.lastError,
    required this.createdAt,
  });

  final String id;
  final String assetId;
  final String platform;
  final String fileName;
  final String status;
  final String? packageIdentifier;
  final int findingsCreated;
  final String? purgedAt;
  final String? lastError;
  final String createdAt;

  factory MobileScanStatusItem.fromJson(Map<String, dynamic> json) {
    return MobileScanStatusItem(
      id: (json['id'] as String?) ?? '',
      assetId: (json['asset_id'] as String?) ?? '',
      platform: (json['platform'] as String?) ?? 'android',
      fileName: (json['file_name'] as String?) ?? '',
      status: (json['status'] as String?) ?? 'queued',
      packageIdentifier: json['package_identifier'] as String?,
      findingsCreated: (json['findings_created'] as num?)?.toInt() ?? 0,
      purgedAt: json['purged_at'] as String?,
      lastError: json['last_error'] as String?,
      createdAt: (json['created_at'] as String?) ?? '',
    );
  }
}

class RemediationJobItem {
  const RemediationJobItem({
    required this.id,
    required this.assetId,
    required this.agentId,
    required this.playbookId,
    required this.status,
    required this.rollbackPerformed,
    this.beforeState,
    this.afterState,
    this.errorMessage,
    required this.createdAt,
  });

  final String id;
  final String assetId;
  final String agentId;
  final String playbookId;
  final String status;
  final bool rollbackPerformed;
  final String? beforeState;
  final String? afterState;
  final String? errorMessage;
  final String createdAt;

  factory RemediationJobItem.fromJson(Map<String, dynamic> json) {
    return RemediationJobItem(
      id: (json['id'] as String?) ?? '',
      assetId: (json['asset_id'] as String?) ?? '',
      agentId: (json['agent_id'] as String?) ?? '',
      playbookId: (json['playbook_id'] as String?) ?? '',
      status: (json['status'] as String?) ?? 'pending',
      rollbackPerformed: (json['rollback_performed'] as bool?) ?? false,
      beforeState: json['before_state'] as String?,
      afterState: json['after_state'] as String?,
      errorMessage: json['error_message'] as String?,
      createdAt: (json['created_at'] as String?) ?? '',
    );
  }
}

class ComplianceReportItem {
  const ComplianceReportItem({
    required this.id,
    required this.framework,
    required this.title,
    required this.status,
    required this.planCodeSnapshot,
    required this.retentionDays,
    this.fileSizeBytes,
    required this.expiresAt,
    required this.createdAt,
  });

  final String id;
  final String framework;
  final String title;
  final String status;
  final String planCodeSnapshot;
  final int retentionDays;
  final int? fileSizeBytes;
  final String expiresAt;
  final String createdAt;

  factory ComplianceReportItem.fromJson(Map<String, dynamic> json) {
    return ComplianceReportItem(
      id: (json['id'] as String?) ?? '',
      framework: (json['framework'] as String?) ?? 'technical_summary',
      title: (json['title'] as String?) ?? 'Compliance Report',
      status: (json['status'] as String?) ?? 'pending',
      planCodeSnapshot: (json['plan_code_snapshot'] as String?) ?? 'lite',
      retentionDays: (json['retention_days'] as num?)?.toInt() ?? 30,
      fileSizeBytes: (json['file_size_bytes'] as num?)?.toInt(),
      expiresAt: (json['expires_at'] as String?) ?? '',
      createdAt: (json['created_at'] as String?) ?? '',
    );
  }
}

class ReportDownloadTicket {
  const ReportDownloadTicket({
    required this.reportId,
    required this.framework,
    required this.downloadUrl,
    required this.objectKey,
    required this.expiresInSeconds,
    this.fileSizeBytes,
  });

  final String reportId;
  final String framework;
  final String downloadUrl;
  final String objectKey;
  final int expiresInSeconds;
  final int? fileSizeBytes;

  factory ReportDownloadTicket.fromJson(Map<String, dynamic> json) {
    return ReportDownloadTicket(
      reportId: (json['report_id'] as String?) ?? '',
      framework: (json['framework'] as String?) ?? '',
      downloadUrl: (json['download_url'] as String?) ?? '',
      objectKey: (json['object_key'] as String?) ?? '',
      expiresInSeconds: (json['expires_in_seconds'] as num?)?.toInt() ?? 600,
      fileSizeBytes: (json['file_size_bytes'] as num?)?.toInt(),
    );
  }
}

class CachedPdfArtifact {
  const CachedPdfArtifact({
    required this.reportId,
    required this.title,
    required this.filePath,
    required this.byteCount,
    required this.validPdfHeader,
    required this.openedSystemViewer,
  });

  final String reportId;
  final String title;
  final String filePath;
  final int byteCount;
  final bool validPdfHeader;
  final bool openedSystemViewer;
}
