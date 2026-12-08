import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:skeletonizer/skeletonizer.dart';
import '../models/api_models.dart';
import '../state/operations_controller.dart';
import '../theme/kawalops_theme.dart';
import '../widgets/common_widgets.dart';
import 'finding_detail_screen.dart';

class PostureScreen extends ConsumerWidget {
  const PostureScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final ops = ref.watch(operationsProvider);
    final controller = ref.read(operationsProvider.notifier);

    final kpi = ops.kpi ?? DashboardKpi.empty();
    final profile = ops.profile;
    final openCriticalOrHigh = ops.findings
        .where(
          (f) =>
              (f.status == 'open' || f.status == 'in_progress') &&
              (f.severity == 'critical' || f.severity == 'high'),
        )
        .take(5)
        .toList();

    return RefreshIndicator(
      onRefresh: () => controller.refreshAll(initial: false),
      child: Skeletonizer(
        enabled: ops.isInitialLoading,
        child: ListView(
          physics: const AlwaysScrollableScrollPhysics(),
          padding: const EdgeInsets.all(16),
          children: [
            if (ops.unreadAlerts > 0) ...[
              Card(
                child: ListTile(
                  leading: const Icon(
                    Icons.notifications_active_outlined,
                    color: KawalOpsPalette.high,
                  ),
                  title: Text(
                    '${ops.unreadAlerts} new push alert${ops.unreadAlerts == 1 ? '' : 's'}',
                    style: const TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  subtitle: Text(
                    ops.latestAlertBanner ?? 'Tap Clear to acknowledge badge',
                    style: const TextStyle(fontSize: 12),
                  ),
                  trailing: TextButton(
                    onPressed: controller.clearUnreadBadgeOptimistic,
                    child: const Text('Clear'),
                  ),
                ),
              ),
              const SizedBox(height: 12),
            ],
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'SECURITY POSTURE SCORE',
                      style: TextStyle(
                        fontSize: 11,
                        letterSpacing: 0.9,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 10),
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.baseline,
                      textBaseline: TextBaseline.alphabetic,
                      children: [
                        Text(
                          kpi.hasData ? '${kpi.securityPostureScore}' : '—',
                          style: TextStyle(
                            fontSize: 38,
                            fontWeight: FontWeight.w800,
                            color: kpi.securityPostureScore >= 80
                                ? KawalOpsPalette.healthy
                                : KawalOpsPalette.medium,
                          ),
                        ),
                        if (kpi.hasData)
                          const Padding(
                            padding: EdgeInsets.only(left: 6),
                            child: Text('/ 100', style: TextStyle(fontSize: 14)),
                          ),
                        const Spacer(),
                        Text(
                          '${kpi.countedAssets} evaluated assets',
                          style: const TextStyle(fontSize: 12),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            'FLEET HEALTH',
                            style: TextStyle(
                              fontSize: 10,
                              letterSpacing: 0.7,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            '${kpi.serversActive} Online • ${kpi.serversOffline} Offline',
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Text(
                            'URGENT FINDINGS',
                            style: TextStyle(
                              fontSize: 10,
                              letterSpacing: 0.7,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Text(
                            '${kpi.criticalCount} Crit • ${kpi.highCount} High',
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 12),
            if (profile != null)
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Text(
                            profile.tenantName,
                            style: const TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          StatusPill(
                            status:
                                '${profile.planName} (${profile.subscriptionStatus})',
                          ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      Text(
                        'Agents: ${profile.agentsUsed}/${profile.agentsLimit ?? '∞'} • '
                        'AI Copilot: ${profile.aiUsed}/${profile.aiLimit ?? '∞'} • '
                        'Retention: ${profile.metricsRetentionDays}d',
                        style: const TextStyle(fontSize: 12),
                      ),
                    ],
                  ),
                ),
              ),
            const SizedBox(height: 18),
            const Text(
              'Priority Incidents',
              style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
            ),
            const SizedBox(height: 8),
            if (openCriticalOrHigh.isEmpty && !ops.isInitialLoading)
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(16),
                  child: Text(
                    'No active Critical or High findings queued right now.',
                    style: TextStyle(fontSize: 13),
                  ),
                ),
              )
            else
              ...openCriticalOrHigh.map(
                (finding) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Card(
                    child: ListTile(
                      onTap: () {
                        Navigator.of(context).push(
                          MaterialPageRoute<void>(
                            builder: (_) =>
                                FindingDetailScreen(findingId: finding.id),
                          ),
                        );
                      },
                      title: Text(
                        finding.title,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      subtitle: Padding(
                        padding: const EdgeInsets.only(top: 6),
                        child: Wrap(
                          spacing: 6,
                          runSpacing: 4,
                          children: [
                            SeverityPill(severity: finding.severity),
                            StatusPill(status: finding.status),
                          ],
                        ),
                      ),
                      trailing: const Icon(Icons.chevron_right_rounded),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
