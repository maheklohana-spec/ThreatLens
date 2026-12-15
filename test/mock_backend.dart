import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// Minimal in-process mock of the ThreatLens backend for widget tests.
class MockBackend {
  MockBackend._(this.server);

  final HttpServer server;
  String analyzeResponse = '{}';
  bool analyzeFails = false;

  static Future<MockBackend> start({String analyzeResponse = '{}'}) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final mock = MockBackend._(server)..analyzeResponse = analyzeResponse;
    server.listen(mock._handle);
    return mock;
  }

  String get url => 'http://127.0.0.1:${server.port}';

  Future<void> _handle(HttpRequest req) async {
    final res = req.response;
    res.headers.contentType = ContentType.json;
    switch (req.uri.path) {
      case '/health':
        res.write('{"status": "ok"}');
        break;
      case '/api/integrations/status':
        res.write('{"virustotal": {"configured": false}, '
            '"abuseipdb": {"configured": false}}');
        break;
      case '/api/history':
        res.write('{"scans": []}');
        break;
      case '/api/analyze':
        if (analyzeFails) {
          res.statusCode = 500;
          res.write('{"detail": "Backend error (HTTP 500)"}');
        } else {
          res.write(analyzeResponse);
        }
        break;
      default:
        res.statusCode = 404;
        res.write('{}');
    }
    await res.close();
  }

  Future<void> stop() => server.close();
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
