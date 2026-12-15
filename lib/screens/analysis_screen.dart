import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';

import '../core/theme/app_theme.dart';
import '../services/api_service.dart';
import '../state/app_state.dart';
import '../widgets/common.dart';
import '../widgets/score_gauge.dart';

/// Threat Analysis page.
///
/// Hierarchy: 1) search/scan controls, 2) analysis status, 3) risk
/// score/classification, 4) provider evidence, 5) indicators/metadata,
/// 6) recommended actions, 7) download report.
class AnalysisScreen extends StatefulWidget {
  const AnalysisScreen({super.key, required this.state});

  final AppState state;

  @override
  State<AnalysisScreen> createState() => _AnalysisScreenState();
}

class _AnalysisScreenState extends State<AnalysisScreen> {
  final _controller = TextEditingController();
  final _formKey = GlobalKey<FormState>();
  bool _loading = false;
  String? _error;
  ThreatResult? _result;
  String? _clientValidationError;

  @override
  void initState() {
    super.initState();
    _result = widget.state.currentResult;
    if (_result != null) _controller.text = _result!.indicator;
    widget.state.addListener(_onStateChanged);
  }

  @override
  void dispose() {
    widget.state.removeListener(_onStateChanged);
    _controller.dispose();
    super.dispose();
  }

  void _onStateChanged() {
    if (mounted && widget.state.currentResult != _result) {
      setState(() => _result = widget.state.currentResult);
    }
  }

  String? _validate(String value) {
    final v = value.trim();
    if (v.isEmpty) return 'Enter an IP address, domain, or file hash.';
    final ipv4 =
        RegExp(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$').firstMatch(v);
    if (ipv4 != null) {
      final ok = ipv4.groups([1, 2, 3, 4]).every((g) {
        final n = int.parse(g!);
        return n >= 0 && n <= 255;
      });
      return ok ? null : 'Invalid IPv4 address.';
    }
    if (RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(v) ||
        RegExp(r'^[0-9a-fA-F]{40}$').hasMatch(v) ||
        RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(v)) {
      return null;
    }
    if (v.contains(':')) {
      // Rough IPv6 sanity: hex groups and colons only.
      return RegExp(r'^[0-9a-fA-F:]+$').hasMatch(v)
          ? null
          : 'Invalid IPv6 address.';
    }
    if (RegExp(
            r'^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}$')
        .hasMatch(v)) {
      return null;
    }
    return 'Not a valid IP address, domain, or MD5/SHA-1/SHA-256 hash.';
  }

  Future<void> _runScan() async {
    if (_loading || !widget.state.backendUp) return;
    final value = _controller.text.trim();
    final validation = _validate(value);
    setState(() {
      _clientValidationError = validation;
      _error = null;
    });
    if (validation != null) return;

    setState(() { _loading = true; _result = null; });
    try {
      final result = await widget.state.scan(value);
      if (mounted) setState(() => _result = result);
    } on HttpException catch (e) {
      if (mounted) setState(() => _error = e.message);
    } on NetworkException catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } catch (e) {
      if (mounted) setState(() => _error = 'Scan failed: $e');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final st = widget.state;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        _scanControls(st),
        const SizedBox(height: 16),
        if (_clientValidationError != null)
          _banner(_clientValidationError!, TL.medium),
        if (_error != null) ...[
          _banner(_error!, TL.critical),
          const SizedBox(height: 16),
        ],
        if (_loading) ...[
          const LinearProgressIndicator(minHeight: 2),
          const SizedBox(height: 24),
        ],
        if (_result != null) ...[
          _statusRow(_result!),
          const SizedBox(height: 16),
          _riskPanel(_result!),
          const SizedBox(height: 16),
          _pair(_evidencePanel(_result!), _metadataPanel(_result!)),
          const SizedBox(height: 16),
          _pair(_dnaPanel(_result!), _actionsPanel(_result!)),
          const SizedBox(height: 16),
          _reportRow(_result!),
        ] else if (!_loading)
          const Panel(
            title: 'Threat Analysis',
            child: EmptyState(
              icon: Icons.search,
              message: 'Enter an indicator above and run Analyze.\n'
                  'Supported: public IPv4/IPv6, domain, MD5/SHA-1/SHA-256.',
            ),
          ),
        const SizedBox(height: 24),
      ],
    );
  }

  Widget _pair(Widget first, Widget second) => LayoutBuilder(
    builder: (context, box) => box.maxWidth < 800
        ? Column(crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [first, const SizedBox(height: 16), second])
        : Row(crossAxisAlignment: CrossAxisAlignment.start,
            children: [Expanded(child: first), const SizedBox(width: 16), Expanded(child: second)]),
  );

  // -- 1) scan controls ------------------------------------------------

  Widget _scanControls(AppState st) {
    return Panel(
      title: 'Indicator Search',
      trailing: _modeToggle(st),
      padding: const EdgeInsets.all(14),
      child: Form(
        key: _formKey,
        child: Row(
          children: [
            Expanded(
              child: TextField(
                controller: _controller,
                onSubmitted: (_) => _runScan(),
                enabled: !_loading,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                decoration: const InputDecoration(
                  hintText: 'e.g. 8.8.8.8, example.com, or a file hash',
                  isDense: true,
                ),
              ),
            ),
            const SizedBox(width: 12),
            ElevatedButton.icon(
              onPressed: st.backendUp && !_loading ? _runScan : null,
              icon: const Icon(Icons.radar, size: 18),
              label: const Text('Deep Scan'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _modeToggle(AppState st) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (st.integrationsLoaded &&
            !st.integrations!.vtConfigured &&
            !st.modeDemo)
          const Padding(
            padding: EdgeInsets.only(right: 8),
            child: Tooltip(
              message:
                  'No provider keys configured; live scans will return UNKNOWN.',
              child: Icon(Icons.info_outline, size: 14, color: TL.medium),
            ),
          ),
        const Text('LIVE', style: TextStyle(fontSize: 10, color: TL.textMuted)),
        Switch(
          value: st.modeDemo,
          onChanged: _loading ? null : (v) {
            st.setModeDemo(v);
            setState(() {});
          },
          materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
        ),
        const Text('DEMO', style: TextStyle(fontSize: 10, color: TL.textMuted)),
      ],
    );
  }

  // -- 2) status --------------------------------------------------------

  Widget _statusRow(ThreatResult r) {
    final color = r.analysisStatus == 'complete'
        ? TL.low
        : r.analysisStatus == 'partial'
            ? TL.medium
            : TL.unknown;
    final label = {
      'complete': 'COMPLETE — all applicable providers responded',
      'partial': 'PARTIAL — only some evidence was usable',
      'unknown': 'UNKNOWN — no usable evidence; missing data is not safety',
    }[r.analysisStatus] ?? 'UNKNOWN — unrecognized analysis status';

    return Panel(
      title: 'Analysis Status',
      padding: const EdgeInsets.all(12),
      child: Wrap(
        spacing: 12,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Icon(
            r.analysisStatus == 'complete'
                ? Icons.check_circle
                : r.analysisStatus == 'partial'
                    ? Icons.warning_amber_rounded
                    : Icons.help_outline,
            size: 16,
            color: color,
          ),
          const SizedBox(width: 8),
          Text(label, style: const TextStyle(fontSize: 12)),
          const SizedBox(width: 12),
          Text('Mode: ${r.isDemo ? 'DEMO (synthetic data)' : 'LIVE'}',
              style: TextStyle(
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                  color: r.isDemo ? TL.medium : TL.accent)),
          const SizedBox(width: 12),
          MonoText(_shortTime(r.analyzedAt)),
        ],
      ),
    );
  }

  String _shortTime(String iso) {
    try {
      final t = DateTime.parse(iso);
      return '${t.year}-${t.month.toString().padLeft(2, '0')}-'
          '${t.day.toString().padLeft(2, '0')} '
          '${t.hour.toString().padLeft(2, '0')}:'
          '${t.minute.toString().padLeft(2, '0')} UTC';
    } catch (_) {
      return iso;
    }
  }

  // -- 3) risk ----------------------------------------------------------

  Widget _riskPanel(ThreatResult r) {
    return Panel(
      title: 'Risk Assessment',
      trailing: RiskChip(level: r.riskLevel),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              ScoreGauge(score: r.threatScore, level: r.riskLevel),
              const SizedBox(width: 20),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('${r.riskLevel} RISK',
                        style: TextStyle(
                            fontSize: 20,
                            fontWeight: FontWeight.w700,
                            color: TL.riskColor(r.riskLevel))),
                    const SizedBox(height: 8),
                    MonoText(r.indicator, size: 13, color: TL.text),
                    const SizedBox(height: 4),
                    Text(
                      'Type: ${_typeLabel(r.indicatorType)}',
                      style:
                          const TextStyle(fontSize: 11, color: TL.textMuted),
                    ),
                    const SizedBox(height: 10),
                    Text(
                      r.scoringExplanation,
                      style: const TextStyle(
                          fontSize: 11.5, height: 1.5, color: TL.textSecondary),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const Divider(height: 24),
          _scoringBreakdown(r),
        ],
      ),
    );
  }

  Widget _scoringBreakdown(ThreatResult r) {
    Widget cell(String label, String value, [Color? c]) => SizedBox(
          width: 135,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(label,
                  style: const TextStyle(
                      fontSize: 10, color: TL.textMuted, letterSpacing: 0.5)),
              const SizedBox(height: 3),
              Text(value,
                  style: TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w600,
                      color: c ?? TL.text)),
            ],
          ),
        );
    final det = _m(r, 'detections');
    final eng = _m(r, 'total_engines');
    final rep = _m(r, 'report_count');
    return Wrap(
      spacing: 20,
      runSpacing: 14,
      children: [
        cell('VIRUSTOTAL', r.vtScore != null ? '${r.vtScore!.toStringAsFixed(1)}%' : 'N/A',
            r.vtScore != null ? TL.accentMuted : null),
        cell('ABUSEIPDB',
            r.abuseScore != null ? '${r.abuseScore!.toStringAsFixed(0)}/100' : 'N/A',
            r.abuseScore != null ? TL.accentMuted : null),
        cell('Detections', '${det ?? '—'} / ${eng ?? '—'}'),
        cell('Abuse Reports', rep ?? '—'),
      ],
    );
  }

  String? _m(ThreatResult r, String key) {
    return r.metadata[key]?.toString();
  }

  // -- 4) evidence ------------------------------------------------------

  Widget _evidencePanel(ThreatResult r) {
    return Panel(
      title: 'Source Intelligence',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ...r.providerStatus.entries.map((e) => Padding(
                padding: const EdgeInsets.only(bottom: 6),
                child: Row(
                  children: [
                    SizedBox(
                      width: 90,
                      child: Text(_providerLabel(e.key),
                          style: const TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: TL.text)),
                    ),
                    _providerStatusChip(e.value),
                  ],
                ),
              )),
          const Divider(height: 20),
          if (r.evidence.isEmpty)
            const Text('No usable evidence returned by providers.',
                style: TextStyle(fontSize: 12, color: TL.textMuted))
          else
            ...r.evidence.map((e) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      SizedBox(
                          width: 90,
                          child: Text(e.source,
                              style: const TextStyle(
                                  fontSize: 10,
                                  color: TL.textMuted))),
                      Expanded(
                        child: Text(e.detail,
                            style: const TextStyle(
                                fontSize: 12,
                                height: 1.4,
                                color: TL.textSecondary)),
                      ),
                    ],
                  ),
                )),
          if (r.providerNote != null && r.providerNote!.isNotEmpty) ...[
            const Divider(height: 20),
            Text(r.providerNote!,
                style: TextStyle(
                    fontSize: 11,
                    height: 1.4,
                    color: r.isDemo ? TL.medium : TL.textMuted,
                    fontStyle: r.isDemo ? FontStyle.normal : FontStyle.italic)),
          ],
        ],
      ),
    );
  }

  String _providerLabel(String key) =>
      key == 'virustotal' ? 'VirusTotal' : 'AbuseIPDB';

  Widget _providerStatusChip(String status) {
    Color c;
    String label;
    switch (status) {
      case 'ok':
        c = TL.low;
        label = 'OK';
        break;
      case 'not_applicable':
        c = TL.unknown;
        label = 'NOT APPLICABLE';
        break;
      case 'not_found':
        c = TL.unknown;
        label = 'NOT FOUND';
        break;
      case 'no_data':
        c = TL.medium;
        label = 'NO DATA';
        break;
      default:
        c = TL.critical;
        label = status.replaceFirst('error:', 'ERROR: ').toUpperCase();
    }
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(
        color: c.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(3),
      ),
      child: Text(label,
          style: TextStyle(
              fontSize: 10, fontWeight: FontWeight.w600, color: c)),
    );
  }

  // -- 5) metadata -------------------------------------------------------

  Widget _metadataPanel(ThreatResult r) {
    final rows = <String, String>{};
    for (final entry in {
      'Country': _m(r, 'country'),
      'ISP / Owner': _m(r, 'isp'),
      'ASN': _m(r, 'asn'),
      'Abuse Confidence': _m(r, 'abuse_confidence'),
    }.entries) {
      if (entry.value != null) rows[entry.key] = entry.value!;
    }

    final tags = (r.metadata['tags'] as List?)?.cast<String>() ?? const [];

    return Panel(
      title: 'Indicator Metadata',
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (rows.isEmpty)
            const Text('No metadata available for this indicator.',
                style: TextStyle(fontSize: 12, color: TL.textMuted))
          else
            Table(
              columnWidths: const {
                0: FixedColumnWidth(130),
                1: FlexColumnWidth(),
              },
              defaultVerticalAlignment: TableCellVerticalAlignment.middle,
              children: rows.entries
                  .map((t) => TableRow(children: [
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 5),
                          child: Text(t.key.toUpperCase(),
                              style: const TextStyle(
                                  fontSize: 10, color: TL.textMuted)),
                        ),
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 5),
                          child: MonoText(t.value, color: TL.text),
                        ),
                      ]))
                  .toList(),
            ),
          if (tags.isNotEmpty) ...[
            const Divider(height: 20),
            const Text('TAGS / LABELS',
                style: TextStyle(fontSize: 10, color: TL.textMuted)),
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: tags
                  .map((t) => Container(
                        padding: const EdgeInsets.symmetric(
                            horizontal: 8, vertical: 3),
                        decoration: BoxDecoration(
                          color: TL.surfaceAlt,
                          borderRadius: BorderRadius.circular(3),
                          border: Border.all(color: TL.border),
                        ),
                        child: Text(t,
                            style: const TextStyle(
                                fontSize: 10, fontFamily: 'monospace')),
                      ))
                  .toList(),
            ),
          ],
        ],
      ),
    );
  }

  // -- Threat DNA -------------------------------------------------------

  Widget _dnaPanel(ThreatResult r) {
    return Panel(
      title: 'Threat DNA',
      child: Column(
        children: r.threatDna
            .map((d) {
              final observed = d.status == 'Observed';
              return Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(
                  children: [
                    SizedBox(
                      width: 46,
                      child: Text(d.code,
                          style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w700,
                              fontFamily: 'monospace',
                              color: observed ? TL.critical : TL.textMuted)),
                    ),
                    SizedBox(
                      width: 110,
                      child: Text(d.label,
                          style: TextStyle(
                              fontSize: 12,
                              color: observed ? TL.text : TL.textMuted)),
                    ),
                    Icon(
                      observed
                          ? Icons.visibility
                          : Icons.visibility_off_outlined,
                      size: 13,
                      color: observed ? TL.medium : TL.textMuted,
                    ),
                    const SizedBox(width: 6),
                    Expanded(
                      child: Text(
                        observed
                            ? (d.basis ?? 'Supported by provider evidence')
                            : 'Not Observed in available data',
                        style: const TextStyle(
                            fontSize: 10.5, height: 1.3, color: TL.textMuted),
                      ),
                    ),
                  ],
                ),
              );
            })
            .toList(),
      ),
    );
  }

  // -- 6) actions -------------------------------------------------------

  Widget _actionsPanel(ThreatResult r) {
    return Panel(
      title: 'Recommended Defensive Actions',
      trailing: RiskChip(level: r.riskLevel, compact: true),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: r.recommendedActions
            .map((a) => Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(Icons.chevron_right,
                          size: 14, color: TL.accent),
                      const SizedBox(width: 4),
                      Expanded(
                          child: Text(a,
                              style: const TextStyle(
                                  fontSize: 12,
                                  height: 1.4,
                                  color: TL.textSecondary))),
                    ],
                  ),
                ))
            .toList(),
      ),
    );
  }

  // -- 7) report ---------------------------------------------------------

  Widget _reportRow(ThreatResult r) {
    final uri = widget.state.api.pdfReportUri(r.id ?? 0);
    return Panel(
      title: 'Report',
      padding: const EdgeInsets.all(12),
      child: Row(
        children: [
          const Icon(Icons.description_outlined, size: 16, color: TL.accent),
          const SizedBox(width: 8),
          const Expanded(
            child: Text(
                'Download a PDF analyst report with evidence, scoring, and limitations.',
                style: TextStyle(fontSize: 12, color: TL.textSecondary)),
          ),
          OutlinedButton.icon(
            onPressed: r.id == null
                ? null
                : () async {
                    try {
                      await launchUrl(uri,
                          mode: LaunchMode.externalApplication);
                    } catch (_) {
                      if (mounted) {
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(
                              content: Text(
                                  'Could not open the report in a browser.')),
                        );
                      }
                    }
                  },
            icon: const Icon(Icons.download, size: 15),
            label: const Text('Download Report'),
          ),
        ],
      ),
    );
  }

  Widget _banner(String message, Color color) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Container(
        padding: const EdgeInsets.all(10),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.1),
          border: Border.all(color: color.withValues(alpha: 0.4)),
          borderRadius: BorderRadius.circular(4),
        ),
        child: Row(
          children: [
            Icon(Icons.error_outline, size: 15, color: color),
            const SizedBox(width: 8),
            Expanded(
                child: Text(message,
                    style:
                        const TextStyle(fontSize: 12, color: TL.text))),
          ],
        ),
      ),
    );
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
