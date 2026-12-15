import 'package:flutter/material.dart';

import '../core/theme/app_theme.dart';
import '../state/app_state.dart';
import '../widgets/common.dart';

/// Integrations: real provider configuration status and setup guidance.
class IntegrationsScreen extends StatefulWidget {
  const IntegrationsScreen({super.key, required this.state});

  final AppState state;

  @override
  State<IntegrationsScreen> createState() => _IntegrationsScreenState();
}

class _IntegrationsScreenState extends State<IntegrationsScreen> {
  @override
  void initState() {
    super.initState();
    widget.state.addListener(_onChange);
    widget.state.refreshBackendStatus();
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
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        const Text('Integrations',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
        const SizedBox(height: 4),
        const Text(
            'Threat intelligence sources and their configuration state. '
            'API keys live only in the backend environment, never in the app.',
            style: TextStyle(fontSize: 12.5, color: TL.textSecondary)),
        const SizedBox(height: 16),
        Panel(
          title: 'VirusTotal',
          child: _providerBody(
            configured: st.integrations?.vtConfigured ?? false,
            supported: 'IPv4/IPv6 reputation, domain reputation, '
                'MD5/SHA-1/SHA-256 file hash lookups',
            envVar: 'VIRUSTOTAL_API_KEY',
            signup: 'https://www.virustotal.com/gui/my-apikey',
          ),
        ),
        const SizedBox(height: 12),
        Panel(
          title: 'AbuseIPDB',
          child: _providerBody(
            configured: st.integrations?.abuseConfigured ?? false,
            supported: 'IP abuse reputation: confidence score, report counts, '
                'country, ISP/usage metadata',
            envVar: 'ABUSEIPDB_API_KEY',
            signup: 'https://www.abuseipdb.com/account/api',
          ),
        ),
        const SizedBox(height: 12),
        const Panel(
          title: 'Demo Mode',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Demo Mode runs entirely offline with zero credentials and zero '
                'external requests, using deterministic synthetic fixtures. Demo '
                'results are clearly labeled and stored separately from live '
                'history. A failed live scan is never silently converted to demo '
                'data.',
                style: TextStyle(
                    fontSize: 12, height: 1.5, color: TL.textSecondary),
              ),
              SizedBox(height: 10),
              Text('Try these demo indicators (Threat Analysis, DEMO on):',
                  style: TextStyle(
                      fontSize: 11.5, color: TL.textMuted)),
              SizedBox(height: 6),
              MonoText('203.0.113.10        low-risk IP'),
              MonoText('198.51.100.24      high-risk IP'),
              MonoText('192.0.2.66         critical-risk IP'),
              MonoText('phishing-simulation.example   suspicious domain'),
              MonoText('44d88612fea8a8f36de82e1278abb02f  malicious hash (EICAR MD5)'),
              MonoText('203.0.113.55       partial provider failure'),
              MonoText('203.0.113.99       insufficient intelligence'),
            ],
          ),
        ),
        const SizedBox(height: 24),
      ],
    );
  }

  Widget _providerBody({
    required bool configured,
    required String supported,
    required String envVar,
    required String signup,
  }) {
    final c = configured ? TL.low : TL.unknown;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(configured ? Icons.check_circle : Icons.remove_circle_outline,
                size: 14, color: c),
            const SizedBox(width: 8),
            Text(
              configured ? 'Configured — live lookups enabled' : 'Not configured',
              style: TextStyle(
                  fontSize: 12, fontWeight: FontWeight.w600, color: c),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Text('Supports: $supported',
            style:
                const TextStyle(fontSize: 11.5, height: 1.5, color: TL.textSecondary)),
        const SizedBox(height: 10),
        const Text('Setup (backend/.env):',
            style: TextStyle(fontSize: 11, color: TL.textMuted)),
        const SizedBox(height: 4),
        Container(
          padding: const EdgeInsets.all(8),
          decoration: BoxDecoration(
            color: TL.surfaceAlt,
            borderRadius: BorderRadius.circular(4),
            border: Border.all(color: TL.border),
          ),
          child: MonoText('$envVar=<your key>', color: TL.text),
        ),
        const SizedBox(height: 6),
        Text('Get a key: $signup (free tier available)',
            style: const TextStyle(fontSize: 10.5, color: TL.textMuted)),
        const SizedBox(height: 6),
        const Text(
          'Lookups are passive reputation queries only. ThreatLens never probes, '
          'scans, or connects to submitted indicators. Public API rate limits '
          'are respected and surfaced, never bypassed.',
          style: TextStyle(fontSize: 11, height: 1.5, color: TL.textMuted),
        ),
      ],
    );
  }
}
