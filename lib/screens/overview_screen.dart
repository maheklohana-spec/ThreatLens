import 'package:flutter/material.dart';

import '../core/theme/app_theme.dart';
import '../state/app_state.dart';
import '../widgets/common.dart';

class OverviewScreen extends StatefulWidget {
  const OverviewScreen({super.key, required this.state, this.onNavigate});

  final AppState state;
  final void Function(int tabIndex)? onNavigate;

  @override
  State<OverviewScreen> createState() => _OverviewScreenState();
}

class _OverviewScreenState extends State<OverviewScreen> {
  bool _includeDemo = false;

  @override
  void initState() {
    super.initState();
    widget.state.addListener(_onChange);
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
    final live = st.history.where((s) => s.mode == 'live').length;
    final demo = st.history.where((s) => s.mode == 'demo').length;
    final scans = st.history.where((s) => _includeDemo ? s.mode == 'demo' : s.mode == 'live').toList();
    const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
    final counts = {for (final level in levels)
      level: scans.where((s) => s.riskLevel == level).length};
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        const Text('Overview', style: TextStyle(fontSize: 26, fontWeight: FontWeight.w800)),
        const SizedBox(height: 6),
        const Text('Threat intelligence workspace  /  Passive reputation analysis',
            style: TextStyle(color: TL.textSecondary, fontSize: 13)),
        const SizedBox(height: 20),
        Container(
          padding: const EdgeInsets.all(20),
          decoration: BoxDecoration(
            gradient: const LinearGradient(colors: [Color(0xff203b60), TL.surface]),
            border: Border.all(color: TL.border),
            borderRadius: BorderRadius.circular(14),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('Investigate an indicator',
                  style: TextStyle(fontSize: 22, fontWeight: FontWeight.w700)),
              const SizedBox(height: 8),
              const Text('Correlate reputation evidence from VirusTotal and AbuseIPDB.',
                  style: TextStyle(color: TL.textSecondary)),
              const SizedBox(height: 16),
              Wrap(spacing: 10, runSpacing: 8, children: [
                ElevatedButton.icon(
                  onPressed: () => widget.onNavigate?.call(1),
                  icon: const Icon(Icons.radar),
                  label: const Text('New analysis')),
                OutlinedButton.icon(
                  onPressed: () => widget.onNavigate?.call(5),
                  icon: const Icon(Icons.playlist_add_check),
                  label: const Text('Analyze multiple')),
              ]),
            ],
          ),
        ),
        const SizedBox(height: 18),
        LayoutBuilder(builder: (context, box) {
          final width = box.maxWidth >= 760 ? (box.maxWidth - 36) / 4 :
              box.maxWidth >= 360 ? (box.maxWidth - 12) / 2 : box.maxWidth;
          return Wrap(spacing: 12, runSpacing: 12, children: [
            SizedBox(width: width, child: StatTile(label: 'Recent scans', value: '${st.history.length}')),
            SizedBox(width: width, child: StatTile(label: 'Live scans', value: '$live', color: TL.accent)),
            SizedBox(width: width, child: StatTile(label: 'Demo scans', value: '$demo', color: TL.medium)),
            SizedBox(width: width, child: StatTile(label: 'Live high / critical',
              value: '${st.history.where((s) => s.mode == "live" && ["HIGH", "CRITICAL"].contains(s.riskLevel)).length}', color: TL.critical)),
          ]);
        }),
        const SizedBox(height: 18),
        Panel(
          title: 'Risk distribution',
          trailing: DropdownButton<bool>(
            value: _includeDemo,
            items: const [
              DropdownMenuItem(value: false, child: Text('Live')),
              DropdownMenuItem(value: true, child: Text('Demo')),
            ],
            onChanged: (value) { if (value != null) setState(() => _includeDemo = value); },
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(_includeDemo ? 'Synthetic demo results only' : 'Live results only',
                style: TextStyle(color: _includeDemo ? TL.medium : TL.textSecondary)),
              const SizedBox(height: 12),
              if (scans.isEmpty) const Text('No scans in this view yet.'),
              for (final level in levels)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 6),
                  child: Row(children: [
                    SizedBox(width: 85, child: Text(level, style: TextStyle(
                      color: TL.riskColor(level), fontWeight: FontWeight.w600, fontSize: 11))),
                    Expanded(child: LinearProgressIndicator(
                      value: scans.isEmpty ? 0 : counts[level]! / scans.length,
                      minHeight: 8,
                      color: TL.riskColor(level),
                      backgroundColor: TL.surfaceAlt,
                      borderRadius: BorderRadius.circular(5),
                    )),
                    const SizedBox(width: 12),
                    SizedBox(width: 30, child: Text('${counts[level]}', textAlign: TextAlign.end)),
                  ]),
                ),
              const SizedBox(height: 6),
              const Text('Based on the most recent records loaded from local history.',
                style: TextStyle(color: TL.textMuted, fontSize: 11)),
            ],
          ),
        ),
        const SizedBox(height: 18),
        Panel(
          title: 'Backend & providers',
          child: Column(children: [
            _status('Local backend', st.backendUp ? 'Connected' : 'Offline', st.backendUp),
            _status('VirusTotal', st.integrationsLoaded ?
              (st.integrations!.vtConfigured ? 'Key configured' : 'Not configured') : 'Unknown',
              st.integrations?.vtConfigured ?? false),
            _status('AbuseIPDB', st.integrationsLoaded ?
              (st.integrations!.abuseConfigured ? 'Key configured' : 'Not configured') : 'Unknown',
              st.integrations?.abuseConfigured ?? false),
            _status('Demo mode', 'Local backend required; no external API calls', st.backendUp),
          ]),
        ),
        const SizedBox(height: 18),
        Panel(
          title: 'Recent activity',
          child: Column(
            children: [
              if (st.history.isEmpty) const Text('No scan history yet.'),
              for (final entry in st.history.take(5))
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  title: MonoText(entry.indicator, color: TL.text),
                  subtitle: Text('${entry.mode.toUpperCase()} · ${entry.analyzedAt}'),
                  trailing: RiskChip(level: entry.riskLevel),
                ),
              Align(alignment: Alignment.centerRight, child: TextButton(
                onPressed: () => widget.onNavigate?.call(2),
                child: const Text('View scan history'),
              )),
            ],
          ),
        ),
      ],
    );
  }

  Widget _status(String label, String detail, bool ok) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 7),
    child: Row(children: [
      Icon(ok ? Icons.check_circle_outline : Icons.info_outline,
          size: 17, color: ok ? TL.low : TL.textMuted),
      const SizedBox(width: 10),
      Expanded(child: Text(label, style: const TextStyle(fontWeight: FontWeight.w600))),
      Expanded(child: Text(detail, style: const TextStyle(color: TL.textSecondary))),
    ]),
  );
}
