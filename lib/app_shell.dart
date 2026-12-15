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

/// Main workstation shell: responsive navigation across the six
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
    final wide = MediaQuery.sizeOf(context).width >= 1250;
    final compact = MediaQuery.sizeOf(context).width < 760;
    return Scaffold(
      body: SafeArea(
        child: Column(
        children: [
          _topBar(),
          if (compact)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: DropdownButton<int>(
                isExpanded: true,
                value: _tab,
                items: [for (var i = 0; i < _labels.length; i++)
                  DropdownMenuItem(value: i, child: Text(_labels[i]))],
                onChanged: (i) { if (i != null) setState(() => _tab = i); },
              ),
            ),
          Expanded(
            child: Row(
              children: [
                if (!compact) NavigationRail(
                  selectedIndex: _tab,
                  onDestinationSelected: (i) => setState(() => _tab = i),
                  extended: wide,
                  minExtendedWidth: 184,
                  labelType: wide ? NavigationRailLabelType.none : NavigationRailLabelType.all,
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
                if (!compact) const VerticalDivider(
                    width: 1, thickness: 1, color: TL.border),
                Expanded(
                  child: Align(
                    alignment: Alignment.topCenter,
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 1600),
                      child: _page(),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
        ),
      ),
    );
  }

  Widget _topBar() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      decoration: const BoxDecoration(
        color: TL.surface,
        border: Border(bottom: BorderSide(color: TL.border)),
      ),
      child: Wrap(
        alignment: WrapAlignment.spaceBetween,
        crossAxisAlignment: WrapCrossAlignment.center,
        spacing: 12,
        runSpacing: 8,
        children: [
          const Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(Icons.shield_outlined, size: 24, color: TL.accent),
              SizedBox(width: 9),
              Text(appTitle, style: TextStyle(fontSize: 19, fontWeight: FontWeight.w800)),
            ],
          ),
          Wrap(
            spacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              _statusPill(
                _state.backendUp ? 'Backend: connected' : 'Backend: offline',
                _state.backendUp ? TL.low : TL.critical,
                _state.backendUp ? null : 'Start the local FastAPI server, then refresh.',
              ),
              _statusPill(
                _state.modeDemo ? 'DEMO MODE' : 'LIVE MODE',
                _state.modeDemo ? TL.medium : TL.accent,
                _state.modeDemo ? 'Synthetic fixture data' : 'Live provider lookups',
              ),
              IconButton(
                tooltip: 'Reconnect backend',
                icon: const Icon(Icons.refresh, size: 19),
                onPressed: () async {
                  await _state.refreshBackendStatus();
                  await _state.refreshHistory();
                },
              ),
            ],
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
