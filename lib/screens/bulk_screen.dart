import 'package:flutter/material.dart';

import '../core/theme/app_theme.dart';
import '../services/api_service.dart';
import '../state/app_state.dart';
import '../widgets/common.dart';

class BulkScreen extends StatefulWidget {
  const BulkScreen({
    super.key,
    required this.state,
    required this.onOpenResult,
  });

  final AppState state;
  final VoidCallback onOpenResult;

  @override
  State<BulkScreen> createState() => _BulkScreenState();
}

class _BulkScreenState extends State<BulkScreen> {
  final _input = TextEditingController();
  List<BulkResult> _results = const [];
  bool _demo = true;
  bool _busy = false;
  String? _error;
  String? _resultMode;

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  Future<void> _run() async {
    if (_busy) return;
    final values = _input.text
        .split(RegExp(r'[\n,]+'))
        .map((v) => v.trim())
        .where((v) => v.isNotEmpty)
        .toList();
    final limit = _demo ? 10 : 4;
    setState(() {
      _error = null;
      _results = const [];
      _resultMode = null;
    });
    if (values.isEmpty || values.length > limit) {
      setState(() => _error = 'Enter 1 to $limit indicators.');
      return;
    }
    final mode = _demo ? 'demo' : 'live';
    setState(() => _busy = true);
    try {
      final results = await widget.state.api.analyzeBulk(values, mode: mode);
      await widget.state.refreshHistory();
      if (mounted) {
        setState(() {
          _results = results;
          _resultMode = mode;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _open(ThreatResult result) async {
    widget.state.currentResult = result;
    widget.state.setModeDemo(result.isDemo);
    widget.onOpenResult();
  }

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        const Text('Bulk Scan',
            style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
        const SizedBox(height: 8),
        const Text('Analyze multiple IP addresses, domains or file hashes. '
            'Reputation lookups only; no active target scanning.'),
        const SizedBox(height: 16),
        Panel(
          title: 'Indicator Batch',
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SwitchListTile(
                title: Text(_demo ? 'DEMO — synthetic results' : 'LIVE — provider lookups'),
                subtitle: Text(_demo
                    ? 'Up to 10 indicators, no external requests.'
                    : 'Up to 4 indicators. Provider quotas still apply.'),
                value: _demo,
                onChanged: _busy ? null : (v) => setState(() { _demo = v; widget.state.setModeDemo(v); }),
              ),
              TextField(
                controller: _input,
                enabled: !_busy,
                maxLines: 6,
                maxLength: 3100,
                decoration: const InputDecoration(
                  labelText: 'One indicator per line or comma separated',
                  hintText: '192.0.2.66\n203.0.113.10\nphishing-simulation.example',
                  alignLabelWithHint: true,
                ),
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 10,
                runSpacing: 8,
                children: [
                  OutlinedButton(
                    onPressed: _busy ? null : () {
                      setState(() {
                        _demo = true;
                        widget.state.setModeDemo(true);
                        _input.text = '192.0.2.66\n203.0.113.10\n203.0.113.99';
                      });
                    },
                    child: const Text('Load demo examples'),
                  ),
                  ElevatedButton.icon(
                    onPressed: _busy || !widget.state.backendUp ? null : _run,
                    icon: const Icon(Icons.radar),
                    label: const Text('Analyze batch'),
                  ),
                ],
              ),
              if (!widget.state.backendUp)
                const Padding(
                  padding: EdgeInsets.only(top: 10),
                  child: Text('Backend offline. Start FastAPI and use Reconnect backend.', style: TextStyle(color: TL.medium)),
                ),
              if (_busy) ...[
                const SizedBox(height: 12),
                const LinearProgressIndicator(),
                const SizedBox(height: 8),
                const Text('Processing indicators sequentially…'),
              ],
              if (_error != null)
                Padding(
                  padding: const EdgeInsets.only(top: 12),
                  child: Text(_error!, style: const TextStyle(color: TL.critical)),
                ),
            ],
          ),
        ),
        if (_results.isNotEmpty) ...[
          const SizedBox(height: 16),
          Panel(
            title: 'Batch Results',
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text('${_results.where((r) => r.result != null).length} of '
                    '${_results.length} analyzed • ${_resultMode!.toUpperCase()}'),
                if (_resultMode == 'demo')
                  const Text('Synthetic demo data — not real intelligence.',
                      style: TextStyle(color: TL.medium)),
                const SizedBox(height: 12),
                for (final item in _results) ...[
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(item.indicator),
                    subtitle: Text(item.result == null
                        ? '${item.status.toUpperCase()}: ${item.detail ?? ""}'
                        : '${item.result!.analysisStatus.toUpperCase()} • '
                            '${item.result!.threatScore ?? "—"}/100 • '
                            '${item.result!.mode.toUpperCase()}\n'
                            '${item.result!.providerStatus.entries.map((e) => "${e.key}: ${e.value}").join(" | ")}'),
                    trailing: item.result == null
                        ? null
                        : RiskChip(level: item.result!.riskLevel),
                    onTap: item.result == null ? null : () => _open(item.result!),
                  ),
                  const Divider(),
                ],
              ],
            ),
          ),
        ],
      ],
    );
  }
}
