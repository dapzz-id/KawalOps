import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../config/app_config.dart';
import '../state/auth_controller.dart';
import '../theme/kawalops_theme.dart';

class LoginScreen extends ConsumerStatefulWidget {
  const LoginScreen({super.key});

  @override
  ConsumerState<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends ConsumerState<LoginScreen> {
  final _emailCtrl = TextEditingController(text: AppConfig.reviewerDemoEmail);
  final _passwordCtrl = TextEditingController(
    text: AppConfig.reviewerDemoPassword,
  );
  final _apiUrlCtrl = TextEditingController(text: AppConfig.defaultApiBaseUrl);
  final _mfaCtrl = TextEditingController();
  bool _showEndpointField = false;

  @override
  void dispose() {
    _emailCtrl.dispose();
    _passwordCtrl.dispose();
    _apiUrlCtrl.dispose();
    _mfaCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final auth = ref.watch(authProvider);
    final controller = ref.read(authProvider.notifier);
    final isMfa = auth.phase == AuthPhase.mfaRequired;

    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 420),
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.all(20),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Row(
                        children: [
                          Container(
                            width: 40,
                            height: 40,
                            decoration: BoxDecoration(
                              color: Theme.of(
                                context,
                              ).colorScheme.primary.withValues(alpha: 0.14),
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(
                                color: Theme.of(
                                  context,
                                ).colorScheme.primary.withValues(alpha: 0.4),
                              ),
                            ),
                            child: Icon(
                              Icons.shield_outlined,
                              color: Theme.of(context).colorScheme.primary,
                            ),
                          ),
                          const SizedBox(width: 12),
                          const Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  'KawalOps Companion',
                                  style: TextStyle(
                                    fontSize: 17,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                                Text(
                                  'Server Health & Security Posture',
                                  style: TextStyle(fontSize: 12),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 18),
                      if (auth.errorMessage != null) ...[
                        Container(
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: KawalOpsPalette.critical.withValues(
                              alpha: 0.12,
                            ),
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(
                              color: KawalOpsPalette.critical.withValues(
                                alpha: 0.45,
                              ),
                            ),
                          ),
                          child: Text(
                            auth.errorMessage!,
                            style: const TextStyle(
                              color: KawalOpsPalette.critical,
                              fontSize: 12,
                            ),
                          ),
                        ),
                        const SizedBox(height: 14),
                      ],
                      if (!isMfa) ...[
                        TextField(
                          controller: _emailCtrl,
                          keyboardType: TextInputType.emailAddress,
                          autofillHints: const [AutofillHints.email],
                          decoration: const InputDecoration(
                            labelText: 'Work Email',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 12),
                        TextField(
                          controller: _passwordCtrl,
                          obscureText: true,
                          autofillHints: const [AutofillHints.password],
                          decoration: const InputDecoration(
                            labelText: 'Password',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 8),
                        Align(
                          alignment: Alignment.centerLeft,
                          child: TextButton(
                            onPressed: () => setState(
                              () => _showEndpointField = !_showEndpointField,
                            ),
                            child: Text(
                              _showEndpointField
                                  ? 'Hide Control Plane URL'
                                  : 'Configure Control Plane URL',
                              style: const TextStyle(fontSize: 12),
                            ),
                          ),
                        ),
                        if (_showEndpointField) ...[
                          TextField(
                            controller: _apiUrlCtrl,
                            keyboardType: TextInputType.url,
                            decoration: const InputDecoration(
                              labelText: 'API Origin',
                              hintText: AppConfig.defaultApiBaseUrl,
                              border: OutlineInputBorder(),
                            ),
                          ),
                          const SizedBox(height: 12),
                        ],
                        FilledButton(
                          onPressed: auth.busy
                              ? null
                              : () => controller.login(
                                  email: _emailCtrl.text,
                                  password: _passwordCtrl.text,
                                  apiBaseUrl: _apiUrlCtrl.text,
                                ),
                          child: auth.busy
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : const Text('Sign In'),
                        ),
                        const SizedBox(height: 12),
                        const Text(
                          'Sessions are stored encrypted in Android Keystore. '
                          'Organization onboarding and account plans are managed by your workspace administrator.',
                          style: TextStyle(fontSize: 11),
                        ),
                      ] else ...[
                        const Text(
                          'Step 2 — Authenticator Verification (MFA)',
                          style: TextStyle(
                            fontSize: 14,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 10),
                        if (auth.totpSecret != null) ...[
                          Container(
                            padding: const EdgeInsets.all(10),
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(
                                color: Theme.of(context).dividerColor,
                              ),
                            ),
                            child: Row(
                              children: [
                                Expanded(
                                  child: SelectableText(
                                    'TOTP Secret: ${auth.totpSecret}',
                                    style: const TextStyle(
                                      fontFamily: 'monospace',
                                      fontSize: 12,
                                    ),
                                  ),
                                ),
                                IconButton(
                                  tooltip: 'Copy TOTP secret',
                                  onPressed: () {
                                    Clipboard.setData(
                                      ClipboardData(text: auth.totpSecret!),
                                    );
                                  },
                                  icon: const Icon(Icons.copy, size: 18),
                                ),
                              ],
                            ),
                          ),
                          const SizedBox(height: 10),
                        ] else ...[
                          TextButton(
                            onPressed: auth.busy
                                ? null
                                : controller.requestTotpSetup,
                            child: const Text(
                              'Need TOTP enrollment? Generate setup secret',
                            ),
                          ),
                        ],
                        TextField(
                          controller: _mfaCtrl,
                          keyboardType: TextInputType.number,
                          decoration: const InputDecoration(
                            labelText: '6-digit TOTP or recovery code',
                            border: OutlineInputBorder(),
                          ),
                        ),
                        const SizedBox(height: 14),
                        Row(
                          children: [
                            OutlinedButton(
                              onPressed: auth.busy
                                  ? null
                                  : controller.cancelMfaChallenge,
                              child: const Text('Back'),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: FilledButton(
                                onPressed: auth.busy
                                    ? null
                                    : () => controller.verifyMfa(_mfaCtrl.text),
                                child: auth.busy
                                    ? const SizedBox(
                                        width: 18,
                                        height: 18,
                                        child: CircularProgressIndicator(
                                          strokeWidth: 2,
                                        ),
                                      )
                                    : const Text('Verify MFA'),
                              ),
                            ),
                          ],
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
