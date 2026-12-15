import 'dart:convert';

import 'dart:async' show TimeoutException;

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

/// ThreatLens backend client. All provider lookups happen server-side;
/// this client talks only to the local FastAPI backend.
class ApiService {
  ApiService({String? baseUrl, this.client})
      : baseUrl = baseUrl ??
            (kDebugMode
                ? const String.fromEnvironment(
                    'THREATLENS_API_BASE',
                    defaultValue: 'http://127.0.0.1:8000',
                  )
                : const String.fromEnvironment(
                    'THREATLENS_API_BASE',
                    defaultValue: 'http://127.0.0.1:8000',
                  ));

  final String baseUrl;
  final http.Client? client;

  Future<http.Response> _get(Uri uri) =>
      client == null ? http.get(uri) : client!.get(uri);

  Future<http.Response> _post(Uri uri, {required Map<String, String> headers, required String body}) =>
      client == null
          ? http.post(uri, headers: headers, body: body)
          : client!.post(uri, headers: headers, body: body);

  Uri _u(String path, [Map<String, String>? q]) =>
      Uri.parse('$baseUrl$path').replace(queryParameters: q);

  Map<String, dynamic> _json(http.Response res, {List<int> ok = const [200]}) {
    final body = utf8.decode(res.bodyBytes);
    Map<String, dynamic> decoded;
    try {
      final d = jsonDecode(body);
      if (d is! Map<String, dynamic>) {
        throw const HttpException('Unexpected response shape');
      }
      decoded = d;
    } catch (_) {
      throw const HttpException('Backend returned invalid JSON');
    }
    if (!ok.contains(res.statusCode)) {
      final detail = decoded['detail'];
      throw HttpException(
        detail is String && detail.isNotEmpty
            ? detail
            : 'Backend error (HTTP ${res.statusCode})',
        uri: res.request?.url,
      );
    }
    return decoded;
  }
}

class HttpException implements Exception {
  const HttpException(this.message, {this.uri});
  final String message;
  final Uri? uri;
  @override
  String toString() => message;
}

class NetworkException implements Exception {
  const NetworkException(this.message);
  final String message;
  @override
  String toString() =>
      'Cannot reach the ThreatLens backend at this address. '
      'Is the backend running? ($message)';
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

class EvidenceItem {
  const EvidenceItem({required this.source, required this.detail});
  final String source;
  final String detail;

  factory EvidenceItem.fromJson(Map<String, dynamic> j) => EvidenceItem(
        source: _s(j['source']),
        detail: _s(j['detail']),
      );
}

class DnaEntry {
  const DnaEntry({
    required this.code,
    required this.label,
    required this.status,
    this.basis,
  });
  final String code;
  final String label;
  final String status; // Observed | Not Observed
  final String? basis;

  factory DnaEntry.fromJson(Map<String, dynamic> j) => DnaEntry(
        code: _s(j['code']),
        label: _s(j['label']),
        status: _s(j['status']),
        basis: j['basis'] == null ? null : _s(j['basis']),
      );
}

class ThreatResult {
  const ThreatResult({
    required this.id,
    required this.indicator,
    required this.indicatorType,
    required this.mode,
    required this.analysisStatus,
    this.threatScore,
    required this.riskLevel,
    this.vtScore,
    this.abuseScore,
    required this.scoringExplanation,
    required this.providerStatus,
    required this.evidence,
    required this.metadata,
    required this.threatDna,
    required this.recommendedActions,
    required this.analyzedAt,
    this.providerNote,
  });

  final int? id;
  final String indicator;
  final String indicatorType; // ip | domain | md5 | sha1 | sha256
  final String mode; // live | demo
  final String analysisStatus; // complete | partial | unknown
  final int? threatScore;
  final String riskLevel; // CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
  final double? vtScore;
  final double? abuseScore;
  final String scoringExplanation;
  final Map<String, String> providerStatus;
  final List<EvidenceItem> evidence;
  final Map<String, dynamic> metadata;
  final List<DnaEntry> threatDna;
  final List<String> recommendedActions;
  final String analyzedAt;
  final String? providerNote;

  bool get isDemo => mode == 'demo';

  factory ThreatResult.fromJson(Map<String, dynamic> j) {
    return ThreatResult(
      id: j['id'] is int ? j['id'] as int : null,
      indicator: _s(j['indicator']),
      indicatorType: _s(j['indicator_type']),
      mode: _s(j['mode'], 'live'),
      analysisStatus: _s(j['analysis_status'], 'unknown'),
      threatScore: j['threat_score'] is int ? j['threat_score'] as int : null,
      riskLevel: _s(j['risk_level'], 'UNKNOWN'),
      vtScore: j['vt_score'] is num ? (j['vt_score'] as num).toDouble() : null,
      abuseScore:
          j['abuse_score'] is num ? (j['abuse_score'] as num).toDouble() : null,
      scoringExplanation: _s(j['scoring_explanation']),
      providerStatus: _stringMap(j['provider_status']),
      evidence: _evidenceList(j['evidence']),
      metadata: j['metadata'] is Map
          ? Map<String, dynamic>.from(j['metadata'] as Map)
          : {},
      threatDna: _dnaList(j['threat_dna']),
      recommendedActions: _stringList(j['recommended_actions']),
      analyzedAt: _s(j['analyzed_at']),
      providerNote: j['provider_note'] == null ? null : _s(j['provider_note']),
    );
  }
}

class HistoryEntry {
  const HistoryEntry({
    required this.id,
    required this.indicator,
    required this.indicatorType,
    required this.mode,
    required this.analyzedAt,
    this.threatScore,
    required this.riskLevel,
    required this.analysisStatus,
    required this.evidenceSummary,
  });

  final int id;
  final String indicator;
  final String indicatorType;
  final String mode;
  final String analyzedAt;
  final int? threatScore;
  final String riskLevel;
  final String analysisStatus;
  final String evidenceSummary;

  factory HistoryEntry.fromJson(Map<String, dynamic> j) => HistoryEntry(
        id: j['id'] is int ? j['id'] as int : -1,
        indicator: _s(j['indicator']),
        indicatorType: _s(j['indicator_type']),
        mode: _s(j['mode'], 'live'),
        analyzedAt: _s(j['analyzed_at']),
        threatScore: j['threat_score'] is int ? j['threat_score'] as int : null,
        riskLevel: _s(j['risk_level'], 'UNKNOWN'),
        analysisStatus: _s(j['analysis_status'], 'unknown'),
        evidenceSummary: _s(j['evidence_summary']),
      );
}

class BulkResult {
  const BulkResult({
    required this.indicator,
    required this.status,
    this.result,
    this.detail,
  });

  final String indicator;
  final String status;
  final ThreatResult? result;
  final String? detail;

  factory BulkResult.fromJson(Map<String, dynamic> j) => BulkResult(
        indicator: _s(j['indicator']),
        status: _s(j['status'], 'error'),
        result: j['result'] is Map<String, dynamic>
            ? ThreatResult.fromJson(j['result'] as Map<String, dynamic>)
            : null,
        detail: j['detail']?.toString(),
      );
}

class IntegrationInfo {
  const IntegrationInfo({
    required this.vtConfigured,
    required this.abuseConfigured,
  });
  final bool vtConfigured;
  final bool abuseConfigured;
}

// ---------------------------------------------------------------------------
// API operations
// ---------------------------------------------------------------------------

extension ApiOperations on ApiService {
  Uri reportUri(int scanId) => Uri.parse('$baseUrl/api/reports/$scanId');

  Uri pdfReportUri(int scanId) => Uri.parse('$baseUrl/api/reports/$scanId/pdf');

  Future<bool> checkHealth() async {
    try {
      final res = await _get(_u('/health'))
          .timeout(const Duration(seconds: 4));
      return res.statusCode == 200;
    } catch (_) {
      return false;
    }
  }

  Future<IntegrationInfo> fetchIntegrations() async {
    try {
      final res = await _get(_u('/api/integrations/status'))
          .timeout(const Duration(seconds: 5));
      final j = _json(res);
      final vt = j['virustotal'] is Map ? j['virustotal'] as Map : const {};
      final ab = j['abuseipdb'] is Map ? j['abuseipdb'] as Map : const {};
      return IntegrationInfo(
        vtConfigured: vt['configured'] == true,
        abuseConfigured: ab['configured'] == true,
      );
    } on HttpException {
      rethrow;
    } catch (e) {
      throw NetworkException(e.toString());
    }
  }

  Future<ThreatResult> analyze(String indicator, {String mode = 'live'}) async {
    try {
      final res = await _post(
            _u('/api/analyze'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'indicator': indicator, 'mode': mode}),
          )
          .timeout(const Duration(seconds: 60));
      return ThreatResult.fromJson(_json(res, ok: const [200]));
    } on HttpException {
      rethrow;
    } catch (e) {
      if (e is http.ClientException || e is TimeoutException) {
        throw NetworkException(e.toString());
      }
      throw NetworkException(e.toString());
    }
  }

  Future<List<BulkResult>> analyzeBulk(List<String> indicators,
      {String mode = 'demo'}) async {
    try {
      final res = await _post(
        _u('/api/analyze/bulk'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({'indicators': indicators, 'mode': mode}),
      ).timeout(const Duration(seconds: 150));
      final rows = _json(res)['results'];
      if (rows is! List) {
        throw const HttpException('Backend returned invalid batch results');
      }
      return rows.map((row) {
        if (row is! Map<String, dynamic>) {
          throw const HttpException('Backend returned invalid batch item');
        }
        return BulkResult.fromJson(row);
      }).toList();
    } on HttpException {
      rethrow;
    } catch (e) {
      throw NetworkException(e.toString());
    }
  }

  Future<List<HistoryEntry>> fetchHistory({int limit = 50}) async {
    try {
      final res = await _get(_u('/api/history', {'limit': '$limit'}))
          .timeout(const Duration(seconds: 8));
      final j = _json(res);
      final scans = j['scans'];
      if (scans is! List) return const [];
      return scans
          .whereType<Map>()
          .map((m) => HistoryEntry.fromJson(Map<String, dynamic>.from(m)))
          .toList();
    } on HttpException {
      rethrow;
    } catch (e) {
      throw NetworkException(e.toString());
    }
  }

  Future<ThreatResult> fetchScan(int id) async {
    try {
      final res = await _get(_u('/api/history/$id'))
          .timeout(const Duration(seconds: 8));
      final j = _json(res);
      final result = j['result'];
      if (result is Map<String, dynamic>) {
        final merged = Map<String, dynamic>.from(result);
        merged['id'] = id;
        return ThreatResult.fromJson(merged);
      }
      throw const HttpException('Stored scan is missing its result payload');
    } on HttpException {
      rethrow;
    } catch (e) {
      if (e is http.ClientException) {
        throw NetworkException(e.toString());
      }
      rethrow;
    }
  }
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

String _s(dynamic v, [String fallback = '']) =>
    v == null ? fallback : v.toString();

Map<String, String> _stringMap(dynamic v) {
  if (v is! Map) return const {};
  return v.map((k, val) => MapEntry(k.toString(), val?.toString() ?? ''));
}

List<EvidenceItem> _evidenceList(dynamic v) {
  if (v is! List) return const [];
  return v
      .whereType<Map>()
      .map((m) => EvidenceItem.fromJson(Map<String, dynamic>.from(m)))
      .toList();
}

List<DnaEntry> _dnaList(dynamic v) {
  if (v is! List) return const [];
  return v
      .whereType<Map>()
      .map((m) => DnaEntry.fromJson(Map<String, dynamic>.from(m)))
      .toList();
}

List<String> _stringList(dynamic v) {
  if (v is! List) return const [];
  return v.whereType<String>().toList();
}
