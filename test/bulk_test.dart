import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:threatlens/services/api_service.dart';

import 'mock_backend.dart';

void main() {
  test('bulk client preserves mixed results and demo mode', () async {
    final client = MockClient((request) async {
      expect(request.url.path, '/api/analyze/bulk');
      expect(jsonDecode(request.body)['mode'], 'demo');
      return http.Response(jsonEncode({
        'results': [
          {
            'indicator': '192.0.2.66',
            'status': 'analyzed',
            'result': jsonDecode(scanBody('192.0.2.66', score: 89)),
          },
          {
            'indicator': 'invalid',
            'status': 'invalid',
            'detail': 'Invalid indicator',
          }
        ]
      }), 200);
    });
    addTearDown(client.close);
    final rows = await ApiService(client: client)
        .analyzeBulk(['192.0.2.66', 'invalid']);
    expect(rows.first.result!.threatScore, 89);
    expect(rows.first.result!.isDemo, isTrue);
    expect(rows.last.status, 'invalid');
    expect(rows.last.result, isNull);
  });
}
