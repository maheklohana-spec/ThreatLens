import 'package:flutter_test/flutter_test.dart';
import 'package:threatlens/main.dart';

void main() {
  testWidgets('app renders the workstation shell and navigates all sections',
      (tester) async {
    await tester.pumpWidget(const ThreatLensApp());
    await tester.pump();

    expect(find.text('ThreatLens'), findsWidgets);
    expect(find.text('Overview'), findsWidgets);

    for (final label in [
      'Threat Analysis',
      'Scan History',
      'Reports',
      'Integrations'
    ]) {
      await tester.tap(find.text(label).last);
      await tester.pumpAndSettle();
    }
    expect(find.text('Scan History'), findsWidgets);
  });

  testWidgets('shows backend offline state when no backend is reachable',
      (tester) async {
    await tester.pumpWidget(const ThreatLensApp());
    await tester.pump(const Duration(seconds: 1));
    await tester.pump(const Duration(seconds: 1));
    expect(find.textContaining('Backend: offline'), findsOneWidget);
  });
}
