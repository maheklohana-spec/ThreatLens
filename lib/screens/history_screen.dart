import 'package:flutter/material.dart';

import '../core/theme/app_theme.dart';
import '../services/api_service.dart';
import '../state/app_state.dart';
import '../widgets/common.dart';

/// Scan History: real persisted scans from the backend database.
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({super.key, required this.state, this.onOpenScan});

  final AppState state;
  final void Function(int tabIndex)? onOpenScan;

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  String _error = '';

  @override
  void initState() {
    super.initState();
    widget.state.addListener(_onChange);
    _reload();
  }

  @override
  void dispose() {
    widget.state.removeListener(_onChange);
    super.dispose();
  }

  void _onChange() {
    if (mounted) setState(() {});
  }

  Future<void> _reload() async {
    try {
      await widget.state.refreshBackendStatus();
      await widget.state.refreshHistory();
      if (mounted) setState(() => _error = '');
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    }
  }

  @override
  Widget build(BuildContext context) {
    final scans = widget.state.history;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Padding(
          padding: const EdgeInsets.all(20),
          child: Row(
            children: [
              const Expanded(
                child: Text('Scan History',
                    style:
                        TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
              ),
              IconButton(
                icon: const Icon(Icons.refresh, size: 18),
                tooltip: 'Refresh',
                onPressed: _reload,
              ),
            ],
          ),
        ),
        Expanded(
          child: scans.isEmpty
              ? (_error.isNotEmpty
                  ? EmptyState(
                      icon: Icons.error_outline, message: _error)
                  : EmptyState(
                      icon: Icons.history,
                      message: widget.state.backendUp
                          ? 'No scans yet. Run an analysis in Threat Analysis.'
                          : 'Backend not reachable. Start the backend and refresh.'))
              : SingleChildScrollView(
                  padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
                  child: SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: DataTable(
                      columns: const [
                        DataColumn(label: Text('Timestamp (UTC)')),
                        DataColumn(label: Text('Indicator')),
                        DataColumn(label: Text('Type')),
                        DataColumn(label: Text('Score'), numeric: true),
                        DataColumn(label: Text('Risk')),
                        DataColumn(label: Text('Status')),
                        DataColumn(label: Text('Mode')),
                        DataColumn(label: Text('')),
                      ],
                      rows: scans
                          .map((s) => DataRow(
                                onSelectChanged: (_) => _open(s.id),
                                cells: [
                                  DataCell(MonoText(
                                      s.analyzedAt.replaceFirst(RegExp(r'\.\d+'), ''),
                                      size: 11)),
                                  DataCell(MonoText(s.indicator,
                                      color: TL.text)),
                                  DataCell(Text(_typeLabel(s.indicatorType),
                                      style: const TextStyle(
                                          fontSize: 11,
                                          color: TL.textSecondary))),
                                  DataCell(Text(
                                      s.threatScore?.toString() ?? '—',
                                      style: TextStyle(
                                          fontSize: 12,
                                          fontWeight: FontWeight.w600,
                                          color: TL.riskColor(s.riskLevel)))),
                                  DataCell(RiskChip(
                                      level: s.riskLevel, compact: true)),
                                  DataCell(Text(s.analysisStatus,
                                      style: const TextStyle(
                                          fontSize: 11,
                                          color: TL.textMuted))),
                                  DataCell(Text(
                                      s.mode.toUpperCase(),
                                      style: TextStyle(
                                          fontSize: 10,
                                          fontWeight: FontWeight.w600,
                                          color: s.mode == 'demo'
                                              ? TL.medium
                                              : TL.accent))),
                                  const DataCell(Icon(Icons.chevron_right,
                                      size: 14, color: TL.textMuted)),
                                ],
                              ))
                          .toList(),
                    ),
                  ),
                ),
        ),
      ],
    );
  }

  Future<void> _open(int id) async {
    try {
      await widget.state.openHistoryEntry(id);
      widget.onOpenScan?.call(1); // Threat Analysis tab
    } on HttpException catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(e.message)));
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }
}

String _typeLabel(String t) {
  switch (t) {
    case 'ip':
      return 'IPv4/IPv6';
    case 'domain':
      return 'Domain';
    case 'md5':
      return 'MD5';
    case 'sha1':
      return 'SHA-1';
    case 'sha256':
      return 'SHA-256';
    default:
      return t;
  }
}
