import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:skeletonizer/skeletonizer.dart';
import '../state/auth_controller.dart';
import '../state/operations_controller.dart';
import '../widgets/common_widgets.dart';
import 'finding_detail_screen.dart';

class FindingsScreen extends ConsumerStatefulWidget {
  const FindingsScreen({super.key});

  @override
  ConsumerState<FindingsScreen> createState() => _FindingsScreenState();
}

class _FindingsScreenState extends ConsumerState<FindingsScreen> {
  String _statusFilter = 'all';

  @override
  Widget build(BuildContext context) {
    final ops = ref.watch(operationsProvider);
    final controller = ref.read(operationsProvider.notifier);
    final canTriage =
        ref.watch(authProvider).me?.hasPermission('finding.triage') ?? false;

    final filtered = ops.findings.where((f) {
      if (_statusFilter == 'all') return true;
      return f.status == _statusFilter;
    }).toList();

    return Column(
      children: [
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
          child: Row(
            children: [
              for (final st in const [
                ('all', 'All'),
                ('open', 'Open'),
                ('in_progress', 'In Progress'),
                ('resolved', 'Resolved'),
                ('false_positive', 'False Positive'),
                ('accepted_risk', 'Accepted Risk'),
              ])
                Padding(
                  padding: const EdgeInsets.only(right: 8),
                  child: FilterChip(
                    label: Text(st.$2, style: const TextStyle(fontSize: 11)),
                    selected: _statusFilter == st.$1,
                    onSelected: (_) => setState(() => _statusFilter = st.$1),
                  ),
                ),
            ],
          ),
        ),
        Expanded(
          child: RefreshIndicator(
            onRefresh: () => controller.refreshAll(initial: false),
            child: Skeletonizer(
              enabled: ops.isInitialLoading,
              child: filtered.isEmpty && !ops.isInitialLoading
                  ? ListView(
                      physics: const AlwaysScrollableScrollPhysics(),
                      padding: const EdgeInsets.all(20),
                      children: const [
                        Card(
                          child: Padding(
                            padding: EdgeInsets.all(20),
                            child: Text(
                              'No findings match the active filter.',
                              textAlign: TextAlign.center,
                              style: TextStyle(fontSize: 13),
                            ),
                          ),
                        ),
                      ],
                    )
                  : ListView.separated(
                      physics: const AlwaysScrollableScrollPhysics(),
                      padding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
                      itemCount: filtered.length,
                      separatorBuilder: (context, index) =>
                          const SizedBox(height: 10),
                      itemBuilder: (context, index) {
                        final finding = filtered[index];
                        return Card(
                          child: InkWell(
                            borderRadius: BorderRadius.circular(10),
                            onTap: () {
                              Navigator.of(context).push(
                                MaterialPageRoute<void>(
                                  builder: (_) =>
                                      FindingDetailScreen(findingId: finding.id),
                                ),
                              );
                            },
                            child: Padding(
                              padding: const EdgeInsets.all(14),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Row(
                                    children: [
                                      SeverityPill(severity: finding.severity),
                                      const SizedBox(width: 8),
                                      StatusPill(status: finding.status),
                                      const Spacer(),
                                      Text(
                                        'Risk ${finding.contextualRiskScore.toStringAsFixed(1)}',
                                        style: const TextStyle(
                                          fontFamily: 'monospace',
                                          fontSize: 11,
                                        ),
                                      ),
                                    ],
                                  ),
                                  const SizedBox(height: 8),
                                  Text(
                                    finding.title,
                                    style: const TextStyle(
                                      fontSize: 14,
                                      fontWeight: FontWeight.w700,
                                    ),
                                  ),
                                  if (canTriage &&
                                      finding.status != 'accepted_risk') ...[
                                    const SizedBox(height: 10),
                                    Wrap(
                                      spacing: 6,
                                      runSpacing: 6,
                                      children: [
                                        for (final act in const [
                                          ('open', 'Open'),
                                          ('in_progress', 'In Progress'),
                                          ('resolved', 'Resolved'),
                                          ('false_positive', 'False Positive'),
                                        ])
                                          ActionChip(
                                            label: Text(
                                              act.$2,
                                              style: const TextStyle(
                                                fontSize: 11,
                                              ),
                                            ),
                                            onPressed: finding.status == act.$1
                                                ? null
                                                : () => controller
                                                      .triageFindingOptimistic(
                                                        findingId: finding.id,
                                                        nextStatus: act.$1,
                                                      ),
                                          ),
                                      ],
                                    ),
                                  ],
                                ],
                              ),
                            ),
                          ),
                        );
                      },
                    ),
            ),
          ),
        ),
      ],
    );
  }
}
