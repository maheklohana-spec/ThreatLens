import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

import 'core/theme/app_theme.dart';
import 'screens/analysis_screen.dart';
import 'screens/bulk_screen.dart';
import 'screens/history_screen.dart';
import 'screens/integrations_screen.dart';
import 'screens/overview_screen.dart';
import 'screens/reports_screen.dart';
import 'services/api_service.dart';
import 'state/app_state.dart';

/// Main workstation shell: compact rail navigation across the five
/// implemented sections, plus a top status bar with backend/mode state.
class AppShell extends StatefulWidget {
  const AppShell({super.key, this.apiBaseUrl, this.httpClient});

  final String? apiBaseUrl;
  final http.Client? httpClient;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  late final AppState _state;
  int _tab = 0;

  static const _labels = [
    'Overview',
    'Threat Analysis',
    'Scan History',
    'Reports',
    'Integrations',
    'Bulk Scan',
  ];
  static const _icons = [
    Icons.space_dashboard_outlined,
    Icons.radar,
    Icons.history,
    Icons.description_outlined,
    Icons.extension_outlined,
    Icons.playlist_add_check,
  ];

  @override
  void initState() {
    super.initState();
    _state = AppState(
      api: ApiService(baseUrl: widget.apiBaseUrl, client: widget.httpClient),
    );
    _state.addListener(_onChange);
    _state.refreshBackendStatus().then((_) => _state.refreshHistory());
  }

  void _onChange() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _state.removeListener(_onChange);
    _state.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Column(
        children: [
          _topBar(),
          Expanded(
            child: Row(
              children: [
                NavigationRail(
                  selectedIndex: _tab,
                  onDestinationSelected: (i) => setState(() => _tab = i),
                  labelType: NavigationRailLabelType.all,
                  minWidth: 64,
                  groupAlignment: -1,
                  destinations: [
                    for (var i = 0; i < _labels.length; i++)
                      NavigationRailDestination(
                        icon: Icon(_icons[i], size: 20),
                        label: Text(_labels[i]),
                      ),
                  ],
                ),
                const VerticalDivider(
                    width: 1, thickness: 1, color: TL.border),
                Expanded(
                  child: _page(),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _topBar() {
    return Container(
      height: 44,
      padding: const EdgeInsets.symmetric(horizontal: 16),
      decoration: const BoxDecoration(
        color: TL.surface,
        border: Border(bottom: BorderSide(color: TL.border)),
      ),
      child: Row(
        children: [
          const Icon(Icons.security, size: 16, color: TL.accent),
          const SizedBox(width: 8),
          const Text(appTitle,
              style: TextStyle(
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 0.5)),
          const SizedBox(width: 16),
          const VerticalDivider(
              width: 1, thickness: 1, indent: 10, endIndent: 10, color: TL.border),
          const SizedBox(width: 16),
          const Spacer(),
          _statusPill(
            _state.backendUp ? 'Backend: connected' : 'Backend: offline',
            _state.backendUp ? TL.low : TL.critical,
            _state.backendUp ? null : 'Start: python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000',
          ),
          const SizedBox(width: 8),
          _statusPill(
            _state.modeDemo ? 'DEMO MODE' : 'LIVE MODE',
            _state.modeDemo ? TL.medium : TL.accent,
            _state.modeDemo
                ? 'Synthetic fixture data — not real intelligence'
                : 'Live provider lookups',
          ),
        ],
      ),
    );
  }

  Widget _statusPill(String text, Color c, String? tooltip) {
    final pill = Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(
        color: c.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(3),
        border: Border.all(color: c.withValues(alpha: 0.4)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 6,
            height: 6,
            decoration: BoxDecoration(color: c, shape: BoxShape.circle),
          ),
          const SizedBox(width: 6),
          Text(text,
              style: TextStyle(
                  fontSize: 10,
                  fontWeight: FontWeight.w600,
                  letterSpacing: 0.4,
                  color: c)),
        ],
      ),
    );
    if (tooltip == null) return pill;
    return Tooltip(message: tooltip, child: pill);
  }

  Widget _page() {
    switch (_tab) {
      case 0:
        return OverviewScreen(
            state: _state, onNavigate: (i) => setState(() => _tab = i));
      case 1:
        return AnalysisScreen(state: _state);
      case 2:
        return HistoryScreen(
            state: _state,
            onOpenScan: (i) => setState(() => _tab = i));
      case 3:
        return ReportsScreen(state: _state);
      case 4:
        return IntegrationsScreen(state: _state);
      case 5:
        return BulkScreen(state: _state, onOpenResult: () => setState(() => _tab = 1));
      default:
        return const SizedBox.shrink();
    }
  }
}

/// Small factory so AppShell can accept an explicit backend base URL
/// (used by tests to point at a mock server).
