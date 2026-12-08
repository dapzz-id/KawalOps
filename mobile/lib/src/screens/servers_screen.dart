import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:skeletonizer/skeletonizer.dart';
import '../state/operations_controller.dart';
import '../widgets/common_widgets.dart';
import 'server_detail_screen.dart';

class ServersScreen extends ConsumerWidget {
  const ServersScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final ops = ref.watch(operationsProvider);
    final controller = ref.read(operationsProvider.notifier);
    final servers = ops.assets
        .where((a) => a.assetType == 'server')
        .toList();

    return RefreshIndicator(
      onRefresh: () => controller.refreshAll(initial: false),
      child: Skeletonizer(
        enabled: ops.isInitialLoading,
        child: servers.isEmpty && !ops.isInitialLoading
            ? ListView(
                physics: const AlwaysScrollableScrollPhysics(),
                padding: const EdgeInsets.all(20),
                children: const [
                  Card(
                    child: Padding(
                      padding: EdgeInsets.all(20),
                      child: Column(
                        children: [
                          Icon(Icons.dns_outlined, size: 36),
                          SizedBox(height: 10),
                          Text(
                            'No monitored Linux servers enrolled',
                            style: TextStyle(fontWeight: FontWeight.w700),
                          ),
                          SizedBox(height: 6),
                          Text(
                            'Enroll a server with kawalops-agent in --mode=readonly '
                            'from your organization dashboard to monitor host health here.',
                            textAlign: TextAlign.center,
                            style: TextStyle(fontSize: 12),
                          ),
                        ],
                      ),
                    ),
                  ),
                ],
              )
            : ListView.separated(
                physics: const AlwaysScrollableScrollPhysics(),
                padding: const EdgeInsets.all(16),
                itemCount: servers.length,
                separatorBuilder: (context, index) => const SizedBox(height: 10),
                itemBuilder: (context, index) {
                  final srv = servers[index];
                  return Card(
                    child: ListTile(
                      onTap: () {
                        Navigator.of(context).push(
                          MaterialPageRoute<void>(
                            builder: (_) =>
                                ServerDetailScreen(assetId: srv.id),
                          ),
                        );
                      },
                      leading: const Icon(Icons.dns_rounded),
                      title: Text(
                        srv.name,
                        style: const TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      subtitle: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            '${srv.identifier} • ${srv.environment}',
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 11,
                            ),
                          ),
                          const SizedBox(height: 4),
                          StatusPill(status: srv.status),
                        ],
                      ),
                      trailing: const Icon(Icons.chevron_right_rounded),
                    ),
                  );
                },
              ),
      ),
    );
  }
}
