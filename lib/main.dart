import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

import 'app_shell.dart';
import 'core/theme/app_theme.dart';

void main() {
  runApp(const ThreatLensApp());
}

class ThreatLensApp extends StatelessWidget {
  const ThreatLensApp({super.key, this.apiBaseUrl, this.httpClient});

  /// Optional backend override, primarily for widget tests.
  final String? apiBaseUrl;
  final http.Client? httpClient;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: appTitle,
      debugShowCheckedModeBanner: false,
      theme: buildTLTheme(),
      home: AppShell(apiBaseUrl: apiBaseUrl, httpClient: httpClient),
    );
  }
}
