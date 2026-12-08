import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:skeletonizer/skeletonizer.dart';
import 'config/app_config.dart';
import 'screens/biometric_lock_screen.dart';
import 'screens/companion_shell.dart';
import 'screens/login_screen.dart';
import 'state/auth_controller.dart';
import 'state/theme_provider.dart';
import 'theme/kawalops_theme.dart';

class KawalOpsCompanionApp extends ConsumerWidget {
  const KawalOpsCompanionApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final themeMode = ref.watch(themeModeProvider);
    final auth = ref.watch(authProvider);

    Widget home;
    switch (auth.phase) {
      case AuthPhase.initializing:
        home = const Scaffold(
          body: SafeArea(
            child: Skeletonizer(
              enabled: true,
              child: Padding(
                padding: EdgeInsets.all(20),
                child: Column(
                  children: [
                    Card(child: SizedBox(height: 110, width: double.infinity)),
                    SizedBox(height: 12),
                    Card(child: SizedBox(height: 80, width: double.infinity)),
                  ],
                ),
              ),
            ),
          ),
        );
      case AuthPhase.unauthenticated:
      case AuthPhase.mfaRequired:
        home = const LoginScreen();
      case AuthPhase.biometricLocked:
        home = const BiometricLockScreen();
      case AuthPhase.authenticated:
        home = const CompanionShell();
    }

    return MaterialApp(
      title: AppConfig.appTitle,
      debugShowCheckedModeBanner: false,
      themeMode: themeMode,
      theme: buildKawalOpsLightTheme(),
      darkTheme: buildKawalOpsDarkTheme(),
      home: home,
    );
  }
}
