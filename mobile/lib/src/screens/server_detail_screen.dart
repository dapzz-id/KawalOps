import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:skeletonizer/skeletonizer.dart';
import '../models/api_models.dart';
import '../state/app_providers.dart';
import '../state/auth_controller.dart';
import '../state/operations_controller.dart';
import '../theme/kawalops_theme.dart';
import '../widgets/common_widgets.dart';

class ServerDetailScreen extends ConsumerStatefulWidget {
  const ServerDetailScreen({super.key, required this.assetId});

  final String assetId;

  @override
  ConsumerState<ServerDetailScreen> createState() => _ServerDetailScreenState();
}

class _ServerDetailScreenState extends ConsumerState<ServerDetailScreen> {
  ServerTelemetryDetail? _telemetry;
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final token = ref.read(authProvider).token;
    if (token == null) return;
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final res = await ref
          .read(apiClientProvider)
          .fetchAssetTelemetry(token: token, assetId: widget.assetId);
      ref.read(connectivityProvider.notifier).markHealthyResponse();
      if (mounted) {
        setState(() {
          _telemetry = res;
          _loading = false;
        });
      }
    } catch (err) {
      ref.read(connectivityProvider.notifier).markNetworkFailure();
      if (mounted) {
        setState(() {
          _error = err.toString();
          _loading = false;
        });
      }
    }
  }

  Widget _metricBar(String label, double pct, String subtitle) {
    final clamped = (pct / 100).clamp(0.0, 1.0);
    final barColor = pct >= 90
        ? KawalOpsPalette.critical
        : pct >= 75
        ? KawalOpsPalette.medium
        : KawalOpsPalette.healthy;

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  label,
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                Text(
                  '${pct.toStringAsFixed(1)}%',
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                    color: barColor,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            ClipRRect(
              borderRadius: BorderRadius.circular(4),
              child: LinearProgressIndicator(
                value: clamped,
                minHeight: 7,
                color: barColor,
              ),
            ),
            const SizedBox(height: 6),
            Text(subtitle, style: const TextStyle(fontSize: 11)),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final me = ref.watch(authProvider).me;
    final canRevoke = me?.hasPermission('agent.revoke') ?? false;
    final data = _telemetry;

    return Scaffold(
      appBar: AppBar(title: Text(data?.name ?? 'Server Health')),
      body: RefreshIndicator(
        onRefresh: _load,
        child: Skeletonizer(
          enabled: _loading,
          child: ListView(
            physics: const AlwaysScrollableScrollPhysics(),
            padding: const EdgeInsets.all(16),
            children: [
              if (_error != null && data == null) ...[
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(_error!, style: const TextStyle(fontSize: 12)),
                        const SizedBox(height: 10),
                        FilledButton(
                          onPressed: _load,
                          child: const Text('Retry'),
                        ),
                      ],
                    ),
                  ),
                ),
              ] else ...[
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                data?.name ?? 'Host Telemetry',
                                style: const TextStyle(
                                  fontSize: 16,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                'Last heartbeat: ${data?.lastHeartbeatAt ?? 'N/A'}',
                                style: const TextStyle(
                                  fontFamily: 'monospace',
                                  fontSize: 11,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(
                                'SBOM packages: ${data?.sbomPackageCount ?? 0} • Agent mode: ${data?.remediationMode ?? 'readonly'}',
                                style: const TextStyle(fontSize: 12),
                              ),
                            ],
                          ),
                        ),
                        StatusPill(status: data?.status ?? 'active'),
                      ],
                    ),
                  ),
                ),
                const SizedBox(height: 12),
                _metricBar(
                  'CPU Utilization',
                  data?.latest?.cpuUsagePct ?? 0,
                  'Load 1m: ${(data?.latest?.loadAvg1m ?? 0).toStringAsFixed(2)}',
                ),
                const SizedBox(height: 10),
                _metricBar(
                  'RAM Utilization',
                  data?.latest?.ramUsagePct ?? 0,
                  (data?.latest?.servicesHealthy ?? true)
                      ? 'Systemd services healthy'
                      : 'Service alert active',
                ),
                const SizedBox(height: 10),
                _metricBar(
                  'Disk Utilization',
                  data?.latest?.diskUsagePct ?? 0,
                  'Partitioned 7-30d time-series store',
                ),
                if (canRevoke &&
                    data != null &&
                    !data.agentRevoked &&
                    data.status == 'active') ...[
                  const SizedBox(height: 16),
                  OutlinedButton.icon(
                    style: OutlinedButton.styleFrom(
                      foregroundColor: KawalOpsPalette.critical,
                      side: const BorderSide(color: KawalOpsPalette.critical),
                    ),
                    icon: const Icon(Icons.gpp_bad_outlined),
                    label: const Text('Revoke Agent mTLS (Pessimistic)'),
                    onPressed: () async {
                      final confirmed = await showPessimisticConfirmDialog(
                        context: context,
                        title: 'Revoke Server Agent mTLS?',
                        description:
                            'Immediately revokes active mTLS credentials for ${data.name}. '
                            'Changes wait for Backend Rust confirmation before updating UI.',
                        confirmLabel: 'Revoke Credentials',
                        onConfirmAsync: () => ref
                            .read(operationsProvider.notifier)
                            .revokeAgentAuthoritative(widget.assetId),
                      );
                      if (confirmed && mounted) {
                        await _load();
                      }
                    },
                  ),
                ],
                const SizedBox(height: 16),
                const Text(
                  'Recent Samples',
                  style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 8),
                if (data == null || data.series.isEmpty)
                  const Card(
                    child: Padding(
                      padding: EdgeInsets.all(14),
                      child: Text(
                        'No recent host samples returned yet.',
                        style: TextStyle(fontSize: 12),
                      ),
                    ),
                  )
                else
                  ...data.series.reversed.take(8).map(
                    (sample) => Padding(
                      padding: const EdgeInsets.only(bottom: 6),
                      child: Card(
                        child: ListTile(
                          dense: true,
                          title: Text(
                            sample.recordedAt,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 11,
                            ),
                          ),
                          subtitle: Text(
                            'CPU ${sample.cpuUsagePct.toStringAsFixed(1)}% • '
                            'RAM ${sample.ramUsagePct.toStringAsFixed(1)}% • '
                            'Disk ${sample.diskUsagePct.toStringAsFixed(1)}%',
                            style: const TextStyle(fontSize: 12),
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
