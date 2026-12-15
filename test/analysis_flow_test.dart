import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:threatlens/main.dart';
import 'package:threatlens/widgets/score_gauge.dart';

import 'mock_backend.dart';

void main() {
  testWidgets('demo scan renders result, evidence, and report action',
      (tester) async {
    final backend = await MockBackend.start(
        analyzeResponse: scanBody('192.0.2.66', score: 89, risk: 'CRITICAL'));
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1440, 1200);
    addTearDown(tester.view.reset);
    try {
      await tester.pumpWidget(ThreatLensApp(apiBaseUrl: backend.url, httpClient: backend.client));
      await tester.pumpAndSettle();

      // Navigate to Threat Analysis.
      await tester.tap(find.text('Threat Analysis').last);
      await tester.pumpAndSettle();

      // Enter the demo indicator and switch to DEMO mode.
      await tester.enterText(
          find.byType(TextField), '192.0.2.66');
      await tester.pump();
      final demoSwitch = find.byType(Switch);
      await tester.tap(demoSwitch.first);
      await tester.pumpAndSettle();
      expect(find.text('DEMO MODE'), findsWidgets);

      // Run the scan.
      await tester.tap(find.text('Deep Scan'));
      await tester.pumpAndSettle();

      // The result view reflects the actual response payload.
      expect(find.textContaining('192.0.2.66'), findsWidgets);
      expect(find.textContaining('CRITICAL'), findsWidgets);
      expect(find.textContaining('48 of 66 engines'), findsOneWidget);
      expect(find.text('Malware C2'), findsOneWidget);
      expect(find.textContaining('synthetic fixture data'), findsOneWidget);
      expect(find.text('Download Report'), findsOneWidget);
    } finally {
      await backend.stop();
    }
  });

  testWidgets('unknown risk renders the UNKNOWN state without a score',
      (tester) async {
    final backend = await MockBackend.start(
        analyzeResponse: scanBody('203.0.113.99',
            score: null, risk: 'UNKNOWN', status: 'unknown'));
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1440, 1200);
    addTearDown(tester.view.reset);
    try {
      await tester.pumpWidget(ThreatLensApp(apiBaseUrl: backend.url, httpClient: backend.client));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Threat Analysis').last);
      await tester.pumpAndSettle();

      await tester.enterText(find.byType(TextField), '203.0.113.99');
      await tester.pump();
      await tester.tap(find.byType(Switch).first);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Deep Scan'));
      await tester.pumpAndSettle();

      expect(find.textContaining('UNKNOWN'), findsWidgets);
      // The gauge shows a dash, not a fabricated zero.
      expect(
        find.descendant(
          of: find.byType(ScoreGauge),
          matching: find.text('—'),
        ),
        findsOneWidget,
      );
      expect(tester.widget<ScoreGauge>(find.byType(ScoreGauge)).score, isNull);
      expect(find.textContaining('no usable evidence'), findsOneWidget);
    } finally {
      await backend.stop();
    }
  });

  testWidgets('a failed live scan shows the error, never fake data',
      (tester) async {
    final backend = await MockBackend.start();
    backend.analyzeFails = true;
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1440, 1200);
    addTearDown(tester.view.reset);
    try {
      await tester.pumpWidget(ThreatLensApp(apiBaseUrl: backend.url, httpClient: backend.client));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Threat Analysis').last);
      await tester.pumpAndSettle();

      await tester.enterText(find.byType(TextField), '8.8.8.8');
      await tester.pump();
      // Stay in LIVE mode on purpose: a live failure must surface.
      await tester.tap(find.text('Deep Scan'));
      await tester.pumpAndSettle();

      expect(find.textContaining('Backend error (HTTP 500)'), findsOneWidget);
      // No fabricated result was rendered.
      expect(find.text('Download Report'), findsNothing);
    } finally {
      await backend.stop();
    }
  });

  testWidgets('invalid input shows a validation message',
      (tester) async {
    final backend = await MockBackend.start();
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(1440, 1200);
    addTearDown(tester.view.reset);
    try {
      await tester.pumpWidget(ThreatLensApp(apiBaseUrl: backend.url, httpClient: backend.client));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Threat Analysis').last);
      await tester.pumpAndSettle();

      await tester.enterText(find.byType(TextField), 'not a real indicator!');
      await tester.pump();
      await tester.tap(find.text('Deep Scan'));
      await tester.pumpAndSettle();

      expect(find.textContaining('Not a valid IP address'), findsOneWidget);
    } finally {
      await backend.stop();
    }
  });
}
