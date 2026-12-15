import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';

import '../core/theme/app_theme.dart';
import '../services/api_service.dart';
import '../state/app_state.dart';
import '../widgets/common.dart';

/// Reports: download the stored report for each persisted scan.
class ReportsScreen extends StatefulWidget {
  const ReportsScreen({super.key, required this.state});

  final AppState state;

  @override
  State<ReportsScreen> createState() => _ReportsScreenState();
}

class _ReportsScreenState extends State<ReportsScreen> {
  @override
  void initState() {
    super.initState();
    widget.state.addListener(_onChange);
    if (widget.state.history.isEmpty) {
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
    final scans = widget.state.history;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        const Text('Reports',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
        const SizedBox(height: 4),
        const Text(
            'Each completed analysis has a downloadable HTML report '
            '(printable to PDF) containing evidence, scoring methodology, '
            'recommended actions, and limitations.',
            style: TextStyle(fontSize: 12.5, color: TL.textSecondary)),
        const SizedBox(height: 16),
        if (!widget.state.backendUp)
          const EmptyState(
              icon: Icons.cloud_off,
              message: 'Backend not reachable — reports are unavailable.')
        else if (scans.isEmpty)
          const EmptyState(
              icon: Icons.description_outlined,
              message: 'No reports yet. Run a scan first.')
        else
          ...scans.map((s) => Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: TL.surface,
                    border: Border.all(color: TL.border),
                    borderRadius: BorderRadius.circular(4),
                  ),
                  child: Row(
                    children: [
                      Icon(
                        s.mode == 'demo'
                            ? Icons.science_outlined
                            : Icons.public,
                        size: 16,
                        color: s.mode == 'demo' ? TL.medium : TL.accent,
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            MonoText(s.indicator, color: TL.text),
                            const SizedBox(height: 2),
                            Text(
                              '${s.riskLevel} · ${s.mode == 'demo' ? 'DEMO' : 'LIVE'} · ${s.analyzedAt}',
                              style: const TextStyle(
                                  fontSize: 10.5, color: TL.textMuted),
                            ),
                          ],
                        ),
                      ),
                      RiskChip(level: s.riskLevel, compact: true),
                      const SizedBox(width: 12),
                      OutlinedButton.icon(
                        onPressed: () async {
                          final uri =
                              widget.state.api.reportUri(s.id);
                          try {
                            await launchUrl(uri,
                                mode: LaunchMode.externalApplication);
                          } catch (_) {
                            if (context.mounted) {
                              ScaffoldMessenger.of(context).showSnackBar(
                                const SnackBar(
                                    content: Text(
                                        'Could not open the report in a browser.')),
                              );
                            }
                          }
                        },
                        icon: const Icon(Icons.download, size: 14),
                        label: const Text('Download', style: TextStyle(fontSize: 12)),
                      ),
                    ],
                  ),
                ),
              )),
        const SizedBox(height: 24),
      ],
    );
  }
}
