import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

/// Deterministic in-memory backend; no sockets or real network in widget tests.
class MockBackend {
  MockBackend({this.analyzeResponse = '{}'}) {
    client = MockClient(_handle);
  }

  late final http.Client client;
  String analyzeResponse;
  bool analyzeFails = false;
  bool offline = false;
  String get url => 'http://127.0.0.1:8000';

  static Future<MockBackend> start({String analyzeResponse = '{}'}) async =>
      MockBackend(analyzeResponse: analyzeResponse);

  Future<http.Response> _handle(http.Request req) async {
    if (offline) return http.Response('{}', 503);
    switch (req.url.path) {
      case '/health':
        return http.Response('{"status":"ok"}', 200);
      case '/api/integrations/status':
        return http.Response('{"virustotal":{"configured":false},'
            '"abuseipdb":{"configured":false}}', 200);
      case '/api/history':
        return http.Response('{"scans":[]}', 200);
      case '/api/analyze':
        return analyzeFails
            ? http.Response('{"detail":"Backend error (HTTP 500)"}', 500)
            : http.Response(analyzeResponse, 200);
      default:
        return http.Response('{}', 404);
    }
  }

  Future<void> stop() async => client.close();
}

String scanBody(String indicator,
        {int? score,
        String risk = 'CRITICAL',
        String mode = 'demo',
        String status = 'partial'}) =>
    jsonEncode({
      'id': 42,
      'indicator': indicator,
      'indicator_type': 'ip',
      'mode': mode,
      'analysis_status': status,
      'threat_score': score,
      'risk_level': risk,
      'vt_score': score?.toDouble(),
      'abuse_score': null,
      'scoring_explanation': status == 'unknown'
          ? 'No usable intelligence was returned from any provider.'
          : 'Demo explanation of the weighted score.',
      'provider_status': {'virustotal': 'ok', 'abuseipdb': 'not_applicable'},
      'evidence': [
        {
          'source': 'VirusTotal',
          'detail': '48 of 66 engines flagged this indicator.'
        }
      ],
      'metadata': {'detections': 48, 'total_engines': 66, 'tags': ['c2']},
      'threat_dna': [
        {
          'code': 'C2',
          'label': 'Malware C2',
          'status': 'Observed',
          'basis': 'tags'
        }
      ],
      'recommended_actions': ['Restrict or block access where feasible.'],
      'analyzed_at': '2025-01-01T12:00:00+00:00',
      'provider_note': 'DEMO MODE: synthetic fixture data.',
    });
