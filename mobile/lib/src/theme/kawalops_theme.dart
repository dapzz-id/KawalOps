import 'package:material_ui/material_ui.dart';

class KawalOpsPalette {
  const KawalOpsPalette._();

  static const Color darkCanvas = Color(0xFF090D12);
  static const Color darkSurface = Color(0xFF0F1620);
  static const Color darkElevated = Color(0xFF151F2C);
  static const Color darkLine = Color(0x2894A3B8);
  static const Color darkInk = Color(0xFFE6EDF5);
  static const Color darkMuted = Color(0xFF8A99AD);
  static const Color darkSignal = Color(0xFF38BDF8);

  static const Color lightCanvas = Color(0xFFF5F7FA);
  static const Color lightSurface = Color(0xFFFFFFFF);
  static const Color lightElevated = Color(0xFFEEF2F7);
  static const Color lightLine = Color(0xFFD7E0EA);
  static const Color lightInk = Color(0xFF0F172A);
  static const Color lightMuted = Color(0xFF475569);
  static const Color lightSignal = Color(0xFF0369A1);

  static const Color critical = Color(0xFFEF4444);
  static const Color high = Color(0xFFF97316);
  static const Color medium = Color(0xFFF59E0B);
  static const Color healthy = Color(0xFF10B981);
}

ThemeData buildKawalOpsDarkTheme() {
  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    scaffoldBackgroundColor: KawalOpsPalette.darkCanvas,
    colorScheme: const ColorScheme.dark(
      surface: KawalOpsPalette.darkSurface,
      primary: KawalOpsPalette.darkSignal,
      onPrimary: Color(0xFF06131F),
      secondary: KawalOpsPalette.healthy,
      error: KawalOpsPalette.critical,
      onSurface: KawalOpsPalette.darkInk,
    ),
    cardTheme: const CardThemeData(
      color: KawalOpsPalette.darkSurface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        side: BorderSide(color: KawalOpsPalette.darkLine),
        borderRadius: BorderRadius.all(Radius.circular(10)),
      ),
    ),
    appBarTheme: const AppBarTheme(
      backgroundColor: KawalOpsPalette.darkSurface,
      foregroundColor: KawalOpsPalette.darkInk,
      elevation: 0,
      surfaceTintColor: Colors.transparent,
    ),
    dividerTheme: const DividerThemeData(color: KawalOpsPalette.darkLine),
  );
}

ThemeData buildKawalOpsLightTheme() {
  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.light,
    scaffoldBackgroundColor: KawalOpsPalette.lightCanvas,
    colorScheme: const ColorScheme.light(
      surface: KawalOpsPalette.lightSurface,
      primary: KawalOpsPalette.lightSignal,
      onPrimary: Colors.white,
      secondary: KawalOpsPalette.healthy,
      error: KawalOpsPalette.critical,
      onSurface: KawalOpsPalette.lightInk,
    ),
    cardTheme: const CardThemeData(
      color: KawalOpsPalette.lightSurface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        side: BorderSide(color: KawalOpsPalette.lightLine),
        borderRadius: BorderRadius.all(Radius.circular(10)),
      ),
    ),
    appBarTheme: const AppBarTheme(
      backgroundColor: KawalOpsPalette.lightSurface,
      foregroundColor: KawalOpsPalette.lightInk,
      elevation: 0,
      surfaceTintColor: Colors.transparent,
    ),
    dividerTheme: const DividerThemeData(color: KawalOpsPalette.lightLine),
  );
}
