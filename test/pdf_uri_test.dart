import 'package:flutter_test/flutter_test.dart';
import 'package:threatlens/services/api_service.dart';

void main() {
  test('PDF report uses the dedicated endpoint and preserves HTML URL', () {
    final api = ApiService(baseUrl: 'http://127.0.0.1:8000');
    expect(api.pdfReportUri(42).path, '/api/reports/42/pdf');
    expect(api.reportUri(42).path, '/api/reports/42');
  });
}
