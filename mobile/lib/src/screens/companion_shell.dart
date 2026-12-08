import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../state/app_providers.dart';
import '../state/operations_controller.dart';
import '../widgets/common_widgets.dart';
import 'finding_detail_screen.dart';
import 'findings_screen.dart';
import 'posture_screen.dart';
import 'scans_reports_screen.dart';
import 'server_detail_screen.dart';
import 'servers_screen.dart';
import 'settings_screen.dart';

class CompanionShell extends ConsumerStatefulWidget {
  const CompanionShell({super.key});

  @override
  ConsumerState<CompanionShell> createState() => _CompanionShellState();
}

class _CompanionShellState extends ConsumerState<CompanionShell> {
  int _tabIndex = 0;
  int _handledRollbackId = 0;

  @override
  Widget build(BuildContext context) {
    final connectivity = ref.watch(connectivityProvider);
    final ops = ref.watch(operationsProvider);
    final controller = ref.read(operationsProvider.notifier);

    ref.listen<OperationsState>(operationsProvider, (previous, next) {
      final rollback = next.rollbackEvent;
      if (rollback != null && rollback.id != _handledRollbackId) {
        _handledRollbackId = rollback.id;
        ScaffoldMessenger.of(context)
          ..hideCurrentSnackBar()
          ..showSnackBar(
            SnackBar(
              content: Text('Triage reverted: ${rollback.message}'),
              action: SnackBarAction(
                label: 'Retry',
                onPressed: () {
                  controller.triageFindingOptimistic(
                    findingId: rollback.findingId,
                    nextStatus: rollback.attemptedStatus,
                    reason: rollback.reason,
                  );
                },
              ),
            ),
          );
      }

      final deepLink = next.pendingDeepLink;
      if (deepLink != null) {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (!mounted) return;
          controller.consumeDeepLink();
          if (deepLink.kind == 'phase2_ops') {
            setState(() => _tabIndex = 2);
          } else if (deepLink.kind == 'finding_detail' &&
              deepLink.findingId != null) {
            Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) =>
                    FindingDetailScreen(findingId: deepLink.findingId!),
              ),
            );
          } else if (deepLink.kind == 'server_telemetry' &&
              deepLink.assetId != null) {
            Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => ServerDetailScreen(assetId: deepLink.assetId!),
              ),
            );
          }
        });
      }
    });

    const pages = <Widget>[
      PostureScreen(),
      ServersScreen(),
      ScansReportsScreen(),
      FindingsScreen(),
      SettingsScreen(),
    ];
    const titles = <String>[
      'Security Posture',
      'Servers & Health',
      'Scans & Compliance PDF',
      'Findings Triage',
      'Companion Settings',
    ];

    return Scaffold(
      appBar: AppBar(title: Text(titles[_tabIndex])),
      body: Column(
        children: [
          OfflineReconnectingBanner(
            visible: connectivity.showBanner,
            reconnecting: connectivity.reconnecting,
            onRetry: () => controller.refreshAll(initial: false),
          ),
          Expanded(child: pages[_tabIndex]),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabIndex,
        onDestinationSelected: (idx) => setState(() => _tabIndex = idx),
        destinations: [
          NavigationDestination(
            icon: Badge(
              isLabelVisible: ops.unreadAlerts > 0,
              label: Text('${ops.unreadAlerts}'),
              child: const Icon(Icons.shield_outlined),
            ),
            selectedIcon: const Icon(Icons.shield_rounded),
            label: 'Posture',
          ),
          const NavigationDestination(
            icon: Icon(Icons.dns_outlined),
            selectedIcon: Icon(Icons.dns_rounded),
            label: 'Servers',
          ),
          const NavigationDestination(
            icon: Icon(Icons.radar_outlined),
            selectedIcon: Icon(Icons.radar_rounded),
            label: 'Scans & PDF',
          ),
          const NavigationDestination(
            icon: Icon(Icons.warning_amber_outlined),
            selectedIcon: Icon(Icons.warning_amber_rounded),
            label: 'Findings',
          ),
          const NavigationDestination(
            icon: Icon(Icons.settings_outlined),
            selectedIcon: Icon(Icons.settings_rounded),
            label: 'Settings',
          ),
        ],
      ),
    );
  }
}
