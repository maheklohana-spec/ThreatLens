import 'package:flutter/material.dart';

import 'app_shell.dart';
import 'core/theme/app_theme.dart';

void main() {
  runApp(const ThreatLensApp());
}

class ThreatLensApp extends StatelessWidget {
  const ThreatLensApp({super.key, this.apiBaseUrl});

  /// Optional backend override, primarily for widget tests.
  final String? apiBaseUrl;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: appTitle,
      debugShowCheckedModeBanner: false,
      theme: buildTLTheme(),
      home: AppShell(apiBaseUrl: apiBaseUrl),
    );
  }
}
