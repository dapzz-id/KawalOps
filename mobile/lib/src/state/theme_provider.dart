import 'dart:async';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'app_providers.dart';

class ThemeController extends Notifier<ThemeMode> {
  bool _disposed = false;

  @override
  ThemeMode build() {
    _disposed = false;
    ref.onDispose(() => _disposed = true);
    Future<void>.microtask(() {
      if (!_disposed) unawaited(_load());
    });
    return ThemeMode.dark;
  }

  Future<void> _load() async {
    final saved = await ref.read(secureStoreProvider).readThemeMode();
    if (_disposed) return;
    if (saved == 'light') {
      state = ThemeMode.light;
    } else if (saved == 'dark') {
      state = ThemeMode.dark;
    }
  }

  Future<void> toggle() async {
    final next = state == ThemeMode.dark ? ThemeMode.light : ThemeMode.dark;
    state = next;
    await ref
        .read(secureStoreProvider)
        .writeThemeMode(next == ThemeMode.light ? 'light' : 'dark');
  }
}

final themeModeProvider = NotifierProvider<ThemeController, ThemeMode>(
  ThemeController.new,
);
