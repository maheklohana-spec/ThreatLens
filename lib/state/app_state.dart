import 'dart:async';

import 'package:flutter/foundation.dart';

import '../services/api_service.dart';

/// Shared application state: backend connectivity, provider status,
/// current analysis, scan history, and the active Live/Demo mode.
class AppState extends ChangeNotifier {
  AppState({ApiService? api}) : api = api ?? ApiService();

  final ApiService api;

  bool _disposed = false;

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  @override
  void notifyListeners() {
    if (!_disposed) super.notifyListeners();
  }

  bool backendUp = false;
  bool integrationsLoaded = false;
  IntegrationInfo? integrations;
  bool _modeDemo = false;
  ThreatResult? currentResult;
  List<HistoryEntry> history = const [];
  String? lastError;

  bool get modeDemo => _modeDemo;

  void setModeDemo(bool demo) {
    if (_modeDemo == demo) return;
    _modeDemo = demo;
    notifyListeners();
  }

  Future<void> refreshBackendStatus() async {
    backendUp = await api.checkHealth();
    if (backendUp) {
      try {
        integrations = await api.fetchIntegrations();
        integrationsLoaded = true;
      } catch (_) {
        integrationsLoaded = false;
      }
    } else {
      integrationsLoaded = false;
      integrations = null;
    }
    notifyListeners();
  }

  Future<void> refreshHistory() async {
    if (!backendUp) return;
    try {
      history = await api.fetchHistory();
      lastError = null;
    } on HttpException catch (e) {
      lastError = e.message;
    } catch (e) {
      lastError = e.toString();
    }
    notifyListeners();
  }

  /// Runs a scan. A live failure is surfaced, never silently replaced
  /// with demo data.
  Future<ThreatResult> scan(String indicator) async {
    final result = await api.analyze(indicator,
        mode: _modeDemo ? 'demo' : 'live');
    currentResult = result;
    await refreshHistory();
    return result;
  }

  Future<void> openHistoryEntry(int id) async {
    currentResult = await api.fetchScan(id);
    notifyListeners();
  }
}
