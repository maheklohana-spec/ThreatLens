import 'package:flutter/material.dart';

/// Professional analyst-workstation palette: neutral navy/charcoal
/// surfaces, subtle borders, restrained blue accent, semantic risk colors.
class TL {
  TL._();

  // Surfaces
  static const Color background = Color(0xFF141923);
  static const Color surface = Color(0xFF1B222E);
  static const Color surfaceAlt = Color(0xFF212A38);
  static const Color border = Color(0xFF2E3947);

  // Accent
  static const Color accent = Color(0xFF4C8DFF);
  static const Color accentDim = Color(0xFF2B4C77);
  static const Color accentMuted = Color(0xFF7FA8E0);

  // Semantic risk
  static const Color critical = Color(0xFFE5484D);
  static const Color high = Color(0xFFE0872F);
  static const Color medium = Color(0xFFD6A615);
  static const Color low = Color(0xFF3FB970);
  static const Color unknown = Color(0xFF8A94A6);

  // Text
  static const Color text = Color(0xFFE6EAF0);
  static const Color textSecondary = Color(0xFFA9B3C2);
  static const Color textMuted = Color(0xFF6E7A8A);

  static Color riskColor(String level) {
    switch (level) {
      case 'CRITICAL':
        return critical;
      case 'HIGH':
        return high;
      case 'MEDIUM':
        return medium;
      case 'LOW':
        return low;
      default:
        return unknown;
    }
  }
}

const String appTitle = 'ThreatLens';

ThemeData buildTLTheme() {
  final scheme = ColorScheme.fromSeed(
    seedColor: TL.accent,
    brightness: Brightness.dark,
  ).copyWith(
    surface: TL.surface,
    primary: TL.accent,
    secondary: TL.accentMuted,
    error: TL.critical,
  );

  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    colorScheme: scheme,
    scaffoldBackgroundColor: TL.background,
    fontFamily: 'Roboto',
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: TL.surfaceAlt,
      hintStyle: const TextStyle(color: TL.textMuted),
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(6),
        borderSide: const BorderSide(color: TL.border),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(6),
        borderSide: const BorderSide(color: TL.border),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(6),
        borderSide: const BorderSide(color: TL.accent, width: 1.4),
      ),
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
    ),
    elevatedButtonTheme: ElevatedButtonThemeData(
      style: ElevatedButton.styleFrom(
        backgroundColor: TL.accent,
        foregroundColor: Colors.white,
        elevation: 0,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: TL.accentMuted,
        side: const BorderSide(color: TL.border),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      ),
    ),
    cardTheme: const CardThemeData(
      color: TL.surface,
      elevation: 0,
      margin: EdgeInsets.zero,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.zero,
        side: BorderSide(color: TL.border),
      ),
    ),
    dividerTheme: const DividerThemeData(color: TL.border, thickness: 1),
    navigationRailTheme: const NavigationRailThemeData(
      backgroundColor: TL.surface,
      selectedIconTheme: IconThemeData(color: TL.accent),
      unselectedIconTheme: IconThemeData(color: TL.textMuted),
      selectedLabelTextStyle: TextStyle(
          color: TL.accent, fontSize: 12, fontWeight: FontWeight.w600),
      unselectedLabelTextStyle: TextStyle(color: TL.textMuted, fontSize: 12),
      indicatorColor: Color(0x224C8DFF),
    ),
    dataTableTheme: const DataTableThemeData(
      headingTextStyle: TextStyle(
          color: TL.textSecondary, fontSize: 12, fontWeight: FontWeight.w600),
      dataTextStyle: TextStyle(
          color: TL.text, fontSize: 12, fontFamily: 'monospace'),
      headingRowColor: WidgetStatePropertyAll(TL.surfaceAlt),
      dividerThickness: 1,
    ),
  );
}
