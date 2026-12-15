import 'package:flutter/material.dart';

import '../core/theme/app_theme.dart';
import '../state/app_state.dart';
import '../widgets/common.dart';

/// Overview: backend + provider status, real scan statistics derived from
/// persisted history, and quick demo-mode entry points.
class OverviewScreen extends StatefulWidget {
  const OverviewScreen({super.key, required this.state, this.onNavigate});

  final AppState state;
  final void Function(int tabIndex)? onNavigate;

  @override
  State<OverviewScreen> createState() => _OverviewScreenState();
}

class _OverviewScreenState extends State<OverviewScreen> {
  @override
  void initState() {
    super.initState();
    widget.state.addListener(_onChange);
    if (!widget.state.backendUp) {
      widget.state.refreshBackendStatus().then((_) => widget.state.refreshHistory());
    }
  }

  @override
  void dispose() {
    widget.state.removeListener(_onChange);
    super.dispose();
  }

  void _onChange() {
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final st = widget.state;
    final scans = st.history;
    final live = scans.where((s) => s.mode == 'live').length;
    final demo = scans.where((s) => s.mode == 'demo').length;
    final critical = scans.where((s) => s.riskLevel == 'CRITICAL').length;
    final high = scans.where((s) => s.riskLevel == 'HIGH').length;

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        const Text('Overview',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
        const SizedBox(height: 4),
        const Text(
            'Cybersecurity threat intelligence for IPs, domains, and file hashes, '
            'correlated from VirusTotal and AbuseIPDB.',
            style: TextStyle(fontSize: 12.5, color: TL.textSecondary)),
        const SizedBox(height: 20),
        Row(
          children: [
            Expanded(
              child: Panel(
                title: 'Backend & Providers',
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _statusLine(
                      'ThreatLens backend (local)',
                      st.backendUp,
                      st.backendUp ? 'Connected' : 'Not reachable',
                    ),
                    _statusLine(
                      'VirusTotal',
                      st.integrations?.vtConfigured ?? false,
                      st.integrationsLoaded
                          ? (st.integrations!.vtConfigured
                              ? 'API key configured'
                              : 'Not configured — live lookups unavailable')
                          : 'Unknown',
                    ),
                    _statusLine(
                      'AbuseIPDB',
                      st.integrations?.abuseConfigured ?? false,
                      st.integrationsLoaded
                          ? (st.integrations!.abuseConfigured
                              ? 'API key configured'
                              : 'Not configured — live lookups unavailable')
                          : 'Unknown',
                    ),
                    _statusLine(
                      'Demo Mode',
                      true,
                      'Available offline, no credentials required',
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: Panel(
                title: 'Scan Activity',
                child: Row(
                  children: [
                    Expanded(
                        child: StatTile(
                            label: 'Total Scans',
                            value: '${scans.length}')),
                    const SizedBox(width: 10),
                    Expanded(
                        child: StatTile(
                            label: 'Live / Demo',
                            value: '$live / $demo',
                            sub: 'persisted in local database')),
                    const SizedBox(width: 10),
                    Expanded(
                        child: StatTile(
                            label: 'Critical + High',
                            value: '${critical + high}',
                            color: critical + high > 0 ? TL.critical : null,
                            sub: 'risk findings in history')),
                  ],
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 16),
        Panel(
          title: 'Getting Started',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              _step('1', 'Go to Threat Analysis and enter an IP, domain, or hash.'),
              _step('2', 'Without API keys, switch to Demo Mode for labeled synthetic data.'),
              _step('3', 'Configure keys in backend/.env to enable live lookups (see Integrations).'),
            ],
          ),
        ),
        const SizedBox(height: 24),
      ],
    );
  }

  Widget _statusLine(String label, bool ok, String detail) {
    final c = ok ? TL.low : TL.unknown;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        children: [
          Icon(ok ? Icons.check_circle : Icons.remove_circle_outline,
              size: 14, color: c),
          const SizedBox(width: 8),
          SizedBox(
              width: 150,
              child: Text(label,
                  style: const TextStyle(
                      fontSize: 12, fontWeight: FontWeight.w600))),
          Expanded(
            child: Text(detail,
                style: const TextStyle(fontSize: 11.5, color: TL.textMuted)),
          ),
        ],
      ),
    );
  }

  Widget _step(String n, String text) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        children: [
          Container(
            width: 18,
            height: 18,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: TL.accent.withValues(alpha: 0.15),
              borderRadius: BorderRadius.circular(3),
            ),
            child: Text(n,
                style: const TextStyle(
                    fontSize: 10, color: TL.accent, fontWeight: FontWeight.w700)),
          ),
          const SizedBox(width: 10),
          Expanded(
              child: Text(text,
                  style: const TextStyle(
                      fontSize: 12, color: TL.textSecondary))),
        ],
      ),
    );
  }
}
