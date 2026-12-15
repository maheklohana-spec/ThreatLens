import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:threatlens/services/api_service.dart';

Map<String, dynamic> _decode(String json) =>
    jsonDecode(json) as Map<String, dynamic>;

void main() {
  group('ThreatResult parsing', () {
    test('parses a complete live scan', () {
      final r = ThreatResult.fromJson(_decode('''
{
  "id": 7,
  "indicator": "192.0.2.66",
  "indicator_type": "ip",
  "mode": "live",
  "analysis_status": "complete",
  "threat_score": 89,
  "risk_level": "CRITICAL",
  "vt_score": 81.8,
  "abuse_score": 100.0,
  "scoring_explanation": "explanation text",
  "provider_status": {"virustotal": "ok", "abuseipdb": "ok"},
  "evidence": [{"source": "VirusTotal", "detail": "54 of 66 engines"}],
  "metadata": {"country": "NL", "isp": "Example", "detections": 54,
               "total_engines": 66, "tags": ["c2", "botnet"]},
  "threat_dna": [{"code": "C2", "label": "Malware C2",
                  "status": "Observed", "basis": "tags"}],
  "recommended_actions": ["Block the indicator"],
  "analyzed_at": "2025-01-01T00:00:00+00:00",
  "provider_note": "All applicable providers responded."
}'''));
      expect(r.indicator, '192.0.2.66');
      expect(r.indicatorType, 'ip');
      expect(r.mode, 'live');
      expect(r.analysisStatus, 'complete');
      expect(r.threatScore, 89);
      expect(r.riskLevel, 'CRITICAL');
      expect(r.vtScore, 81.8);
      expect(r.abuseScore, 100.0);
      expect(r.providerStatus['virustotal'], 'ok');
      expect(r.evidence, hasLength(1));
      expect(r.metadata['country'], 'NL');
      expect(r.threatDna.first.status, 'Observed');
      expect(r.recommendedActions.first, 'Block the indicator');
      expect(r.isDemo, isFalse);
    });

    test('parses unknown risk state with null score', () {
      final r = ThreatResult.fromJson(_decode('''
{
  "id": 8,
  "indicator": "203.0.113.99",
  "indicator_type": "ip",
  "mode": "live",
  "analysis_status": "unknown",
  "threat_score": null,
  "risk_level": "UNKNOWN",
  "vt_score": null,
  "abuse_score": null,
  "scoring_explanation": "no evidence",
  "provider_status": {"virustotal": "no_data", "abuseipdb": "not_found"},
  "evidence": [],
  "metadata": {"tags": []},
  "threat_dna": [],
  "recommended_actions": ["do not treat as safe"],
  "analyzed_at": "2025-01-01T00:00:00+00:00",
  "provider_note": null
}'''));
      expect(r.threatScore, isNull);
      expect(r.riskLevel, 'UNKNOWN');
      expect(r.analysisStatus, 'unknown');
      expect(r.evidence, isEmpty);
      expect(r.vtScore, isNull);
    });

    test('marks demo mode', () {
      final r = ThreatResult.fromJson(_decode('''
{"id":1,"indicator":"203.0.113.10","indicator_type":"ip","mode":"demo",
 "analysis_status":"complete","threat_score":2,"risk_level":"LOW",
 "scoring_explanation":"","provider_status":{},"evidence":[],
 "metadata":{},"threat_dna":[],"recommended_actions":[],
 "analyzed_at":"2025-01-01T00:00:00+00:00"}'''));
      expect(r.isDemo, isTrue);
    });

    test('tolerates malformed payloads without crashing', () {
      final r = ThreatResult.fromJson(_decode(
          '{"id":2,"indicator":"x","indicator_type":"ip","mode":"live",'
          '"analysis_status":"partial","risk_level":"MEDIUM",'
          '"scoring_explanation":"", "provider_status": null,'
          '"evidence": "garbage", "metadata": "nope",'
          '"threat_dna": 5, "recommended_actions": null,'
          '"analyzed_at":"t"}'));
      expect(r.providerStatus, isEmpty);
      expect(r.evidence, isEmpty);
      expect(r.threatDna, isEmpty);
      expect(r.recommendedActions, isEmpty);
      expect(r.threatScore, isNull);
    });
  });

  group('HistoryEntry parsing', () {
    test('parses list entries', () {
      final e = HistoryEntry.fromJson(_decode('''
{"id": 12, "indicator": "example.com", "indicator_type": "domain",
 "mode": "demo", "analyzed_at": "2025-01-01T00:00:00+00:00",
 "threat_score": 23, "risk_level": "LOW",
 "analysis_status": "partial", "evidence_summary": "VT: 5 of 90"}'''));
      expect(e.id, 12);
      expect(e.mode, 'demo');
      expect(e.threatScore, 23);
      expect(e.riskLevel, 'LOW');
    });

    test('null score parses to null', () {
      final e = HistoryEntry.fromJson(_decode('''
{"id": 13, "indicator": "203.0.113.99", "indicator_type": "ip",
 "mode": "live", "analyzed_at": "t", "threat_score": null,
 "risk_level": "UNKNOWN", "analysis_status": "unknown",
 "evidence_summary": "No usable evidence"}'''));
      expect(e.threatScore, isNull);
    });
  });
}
