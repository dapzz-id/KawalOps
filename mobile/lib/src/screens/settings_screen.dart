import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../state/auth_controller.dart';
import '../state/operations_controller.dart';
import '../state/theme_provider.dart';
import '../theme/kawalops_theme.dart';

class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authProvider);
    final authController = ref.read(authProvider.notifier);
    final themeMode = ref.watch(themeModeProvider);
    final profile = ref.watch(operationsProvider).profile;
    final me = auth.me;

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        if (me != null)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    me.email,
                    style: const TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Role: ${me.role.replaceAll('_', ' ')} • MFA: ${me.mfa ? 'Verified' : 'Pending'}',
                    style: const TextStyle(fontSize: 12),
                  ),
                  if (me.tenantLocators.length > 1) ...[
                    const SizedBox(height: 12),
                    DropdownButtonFormField<String>(
                      initialValue: me.activeTenantId,
                      decoration: const InputDecoration(
                        labelText: 'Active Organization',
                        border: OutlineInputBorder(),
                      ),
                      items: me.tenantLocators
                          .map(
                            (id) => DropdownMenuItem(
                              value: id,
                              child: Text(
                                id == me.activeTenantId
                                    ? '${me.tenantName} (${me.tenantSlug})'
                                    : id,
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                          )
                          .toList(),
                      onChanged: (nextId) {
                        if (nextId != null && nextId != me.activeTenantId) {
                          authController.switchTenant(nextId);
                        }
                      },
                    ),
                  ],
                ],
              ),
            ),
          ),
        const SizedBox(height: 12),
        Card(
          child: Column(
            children: [
              SwitchListTile(
                title: const Text('Dark Mode ("Midnight Telemetry")'),
                subtitle: const Text('Toggle dark/light theme preference'),
                value: themeMode == ThemeMode.dark,
                onChanged: (_) => ref.read(themeModeProvider.notifier).toggle(),
              ),
              const Divider(height: 1),
              SwitchListTile(
                title: const Text('Local Biometric Lock'),
                subtitle: Text(
                  auth.biometricSupported
                      ? 'Require fingerprint/device credential on cold start'
                      : 'Biometric hardware unavailable on this device',
                ),
                value: auth.biometricEnabled,
                onChanged: auth.biometricSupported
                    ? (val) => authController.setBiometricEnabled(val)
                    : null,
              ),
            ],
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Security & Companion Compliance',
                  style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
                ),
                const SizedBox(height: 6),
                Text(
                  'Session Storage: Android Keystore encrypted (zero plaintext SharedPreferences)\n'
                  'Push Alerts (FCM): ${auth.fcmConfigured && auth.fcmToken != null ? 'Registered' : 'Awaiting Firebase google-services.json'}\n'
                  'Plan Status: ${profile?.planName ?? '—'} (${profile?.subscriptionStatus ?? '—'})',
                  style: const TextStyle(fontSize: 12, height: 1.5),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 18),
        FilledButton.icon(
          style: FilledButton.styleFrom(
            backgroundColor: KawalOpsPalette.critical,
            foregroundColor: Colors.white,
          ),
          onPressed: auth.busy ? null : authController.logout,
          icon: const Icon(Icons.logout_rounded),
          label: Text(
            auth.busy ? 'Revoking device...' : 'Sign Out & Revoke FCM Token',
          ),
        ),
      ],
    );
  }
}
