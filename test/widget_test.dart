import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'mock_backend.dart';
import 'package:threatlens/main.dart';

void main() {
  testWidgets('app renders the workstation shell and navigates all sections',
      (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1440, 1000);
    addTearDown(tester.view.reset);
    final backend = MockBackend()..offline = true;
    addTearDown(backend.stop);
    await tester.pumpWidget(ThreatLensApp(httpClient: backend.client));
    await tester.pump();

    expect(find.text('ThreatLens'), findsWidgets);
    expect(find.text('Overview'), findsWidgets);

    for (final label in [
      'Threat Analysis',
      'Scan History',
      'Reports',
      'Integrations',
      'Bulk Scan'
    ]) {
      await tester.tap(find.text(label).last);
      await tester.pumpAndSettle();
    }
    expect(find.text('Scan History'), findsWidgets);
  });

  testWidgets('shows backend offline state when no backend is reachable',
      (tester) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1440, 1000);
    addTearDown(tester.view.reset);
    final backend = MockBackend()..offline = true;
    addTearDown(backend.stop);
    await tester.pumpWidget(ThreatLensApp(httpClient: backend.client));
    await tester.pump(const Duration(seconds: 1));
    await tester.pump(const Duration(seconds: 1));
    expect(find.textContaining('Backend: offline'), findsOneWidget);
  });
}
