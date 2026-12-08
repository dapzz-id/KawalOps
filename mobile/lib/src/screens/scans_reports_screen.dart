import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';
import 'package:skeletonizer/skeletonizer.dart';
import '../models/api_models.dart';
import '../state/auth_controller.dart';
import '../state/operations_controller.dart';
import '../theme/kawalops_theme.dart';
import '../widgets/common_widgets.dart';

class ScansReportsScreen extends ConsumerStatefulWidget {
  const ScansReportsScreen({super.key});

  @override
  ConsumerState<ScansReportsScreen> createState() => _ScansReportsScreenState();
}

class _ScansReportsScreenState extends ConsumerState<ScansReportsScreen> {
  String? _downloadingReportId;

  Future<void> _handleTriggerVerifiedScan(AssetItem target) async {
    final confirmed = await showPessimisticConfirmDialog(
      context: context,
      title: 'Run Verified External Scan',
      description:
          'Queue a non-destructive Web/TLS/API check for verified target ${target.identifier}. '
          'Execution runs serially (Concurrency = 1) on the control plane.',
      confirmLabel: 'Start Verified Scan',
      destructive: false,
      onConfirmAsync: () => ref
          .read(operationsProvider.notifier)
          .triggerVerifiedScanAuthoritative(assetId: target.id),
    );
    if (confirmed && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('External scan queued for ${target.identifier}')),
      );
    }
  }

  Future<void> _handleDownloadPdf(ComplianceReportItem report) async {
    setState(() => _downloadingReportId = report.id);
    try {
      final artifact = await ref
          .read(operationsProvider.notifier)
          .downloadAndOpenCompliancePdf(
            reportId: report.id,
            title: report.title,
          );
      if (!mounted) return;
      setState(() => _downloadingReportId = null);
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Compliance PDF Ready'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                artifact.title,
                style: const TextStyle(fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 8),
              Text(
                'Verified %PDF- document (${artifact.byteCount} bytes) downloaded cleanly via R2 Presigned URL.',
                style: const TextStyle(fontSize: 12),
              ),
              const SizedBox(height: 8),
              Text(
                artifact.openedSystemViewer
                    ? 'Handed off to Android system PDF viewer.'
                    : 'Cached locally inside app temp storage.',
                style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
              ),
            ],
          ),
          actions: [
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Done'),
            ),
          ],
        ),
      );
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('PDF download failed: $err')),
        );
      }
    } finally {
      if (mounted) {
        setState(() => _downloadingReportId = null);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final ops = ref.watch(operationsProvider);
    final controller = ref.read(operationsProvider.notifier);
    final me = ref.watch(authProvider).me;

    final canWriteAssets = me?.hasPermission('asset.write') ?? false;
    final canReadReports =
        (me?.hasPermission('report.read') ?? false) ||
        (me?.hasPermission('report.read_technical') ?? false);
    final isTrial = ops.profile?.subscriptionStatus == 'trial';

    final externalAssets = ops.assets
        .where(
          (a) => a.assetType == 'domain' || a.assetType == 'api_endpoint',
        )
        .toList();

    return RefreshIndicator(
      onRefresh: () => controller.refreshAll(initial: false),
      child: Skeletonizer(
        enabled: ops.isInitialLoading,
        child: ListView(
          physics: const AlwaysScrollableScrollPhysics(),
          padding: const EdgeInsets.all(16),
          children: [
            const Text(
              'VERIFIED EXTERNAL TARGETS',
              style: TextStyle(
                fontSize: 11,
                letterSpacing: 0.9,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            if (externalAssets.isEmpty)
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(14),
                  child: Text(
                    'No domain or API targets registered yet.',
                    style: TextStyle(fontSize: 12),
                  ),
                ),
              )
            else
              ...externalAssets.map((asset) {
                final verified = asset.status == 'verified';
                return Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Card(
                    child: ListTile(
                      title: Text(
                        asset.name,
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      subtitle: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            asset.identifier,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 11,
                            ),
                          ),
                          const SizedBox(height: 4),
                          StatusPill(status: asset.status),
                        ],
                      ),
                      trailing: verified && canWriteAssets
                          ? FilledButton(
                              onPressed: () =>
                                  _handleTriggerVerifiedScan(asset),
                              child: const Text('Run Verified Scan'),
                            )
                          : const Icon(Icons.lock_outline_rounded, size: 18),
                    ),
                  ),
                );
              }),

            const SizedBox(height: 16),
            const Text(
              'SCAN QUEUE PIPELINE (CONCURRENCY = 1)',
              style: TextStyle(
                fontSize: 11,
                letterSpacing: 0.9,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            if (ops.externalScans.isEmpty && ops.mobileScans.isEmpty)
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(14),
                  child: Text(
                    'No recent external or mobile static scan runs queued.',
                    style: TextStyle(fontSize: 12),
                  ),
                ),
              )
            else ...[
              ...ops.externalScans.take(5).map(
                (run) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: QueueStageStepperCard(
                    title: 'External Scan (${run.scanScope})',
                    subtitle:
                        'Findings +${run.findingsCreated} created / ${run.findingsUpdated} updated',
                    status: run.status,
                    stage: run.stage,
                    tierPriority: run.tierPriority,
                    lastError: run.lastError,
                  ),
                ),
              ),
              ...ops.mobileScans.take(5).map(
                (mob) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: QueueStageStepperCard(
                    title: 'Mobile Static (${mob.fileName})',
                    subtitle:
                        mob.packageIdentifier ?? '${mob.platform} static audit',
                    status: mob.status,
                    stage: mob.status,
                    lastError: mob.lastError,
                    trailingBadge: mob.purgedAt != null
                        ? 'R2 Binary Purged'
                        : null,
                  ),
                ),
              ),
            ],

            const SizedBox(height: 16),
            const Text(
              'SAFE REMEDIATION STATUS MONITOR',
              style: TextStyle(
                fontSize: 11,
                letterSpacing: 0.9,
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 8),
            if (ops.remediations.isEmpty)
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(14),
                  child: Text(
                    'No allowlisted remediation jobs dispatched.',
                    style: TextStyle(fontSize: 12),
                  ),
                ),
              )
            else
              ...ops.remediations.take(6).map(
                (rem) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(12),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  rem.playbookId,
                                  style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 13,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                              ),
                              StatusPill(status: rem.status),
                            ],
                          ),
                          if (rem.rollbackPerformed) ...[
                            const SizedBox(height: 6),
                            const Text(
                              'Auto-Rolled Back cleanly to pre-change snapshot',
                              style: TextStyle(
                                fontSize: 11,
                                color: KawalOpsPalette.medium,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ],
                          if (rem.errorMessage != null &&
                              rem.errorMessage!.isNotEmpty) ...[
                            const SizedBox(height: 4),
                            Text(
                              rem.errorMessage!,
                              style: const TextStyle(
                                fontSize: 11,
                                color: KawalOpsPalette.critical,
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                ),
              ),

            if (canReadReports) ...[
              const SizedBox(height: 16),
              const Text(
                'COMPLIANCE PDF REPORTS (R2 PRESIGNED)',
                style: TextStyle(
                  fontSize: 11,
                  letterSpacing: 0.9,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 8),
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(12),
                  child: Text(
                    'Scope Note: Automated compliance PDFs indicate continuous technical readiness '
                    'and do not replace manual Penetration Testing (PTaaS) audits.',
                    style: TextStyle(fontSize: 11),
                  ),
                ),
              ),
              const SizedBox(height: 8),
              if (isTrial)
                const Card(
                  child: Padding(
                    padding: EdgeInsets.all(14),
                    child: Text(
                      'Compliance PDF export is disabled on Trial organizations.',
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                )
              else if (ops.reports.isEmpty)
                const Card(
                  child: Padding(
                    padding: EdgeInsets.all(14),
                    child: Text(
                      'No compliance PDF artifacts available yet.',
                      style: TextStyle(fontSize: 12),
                    ),
                  ),
                )
              else
                ...ops.reports.take(8).map(
                  (rep) => Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Card(
                      child: ListTile(
                        title: Text(
                          rep.title,
                          style: const TextStyle(
                            fontSize: 13,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        subtitle: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              '${rep.framework} • ${rep.retentionDays}d retention',
                              style: const TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 11,
                              ),
                            ),
                            const SizedBox(height: 4),
                            StatusPill(status: rep.status),
                          ],
                        ),
                        trailing: rep.status == 'ready'
                            ? FilledButton.icon(
                                onPressed: _downloadingReportId == rep.id
                                    ? null
                                    : () => _handleDownloadPdf(rep),
                                icon: _downloadingReportId == rep.id
                                    ? const SizedBox(
                                        width: 14,
                                        height: 14,
                                        child: CircularProgressIndicator(
                                          strokeWidth: 2,
                                        ),
                                      )
                                    : const Icon(
                                        Icons.picture_as_pdf_outlined,
                                        size: 16,
                                      ),
                                label: const Text('Open PDF'),
                              )
                            : const SizedBox.shrink(),
                      ),
                    ),
                  ),
                ),
            ],
          ],
        ),
      ),
    );
  }
}
