import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../core/theme/app_theme.dart';

/// Flat ring gauge for the threat score. UNKNOWN renders a neutral dash.
class ScoreGauge extends StatelessWidget {
  const ScoreGauge({super.key, required this.score, required this.level});

  final int? score;
  final String level;

  @override
  Widget build(BuildContext context) {
    final color = TL.riskColor(level);
    final display = score?.toString() ?? '—';
    return SizedBox(
      width: 128,
      height: 128,
      child: CustomPaint(
        painter: _GaugePainter(
          progress: (score ?? 0) / 100.0,
          color: color,
          indeterminate: score == null,
        ),
        child: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(display,
                  style: TextStyle(
                      fontSize: 32,
                      fontWeight: FontWeight.w600,
                      color: score == null ? TL.unknown : color,
                      height: 1)),
              const Text('/100',
                  style: TextStyle(fontSize: 10, color: TL.textMuted)),
            ],
          ),
        ),
      ),
    );
  }
}

class _GaugePainter extends CustomPainter {
  _GaugePainter({required this.progress, required this.color,
      required this.indeterminate});

  final double progress;
  final Color color;
  final bool indeterminate;

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.width - 10) / 2;
    const strokeWidth = 8.0;

    final track = Paint()
      ..color = TL.surfaceAlt
      ..style = PaintingStyle.stroke
      ..strokeWidth = strokeWidth;
    canvas.drawCircle(center, radius, track);

    if (indeterminate) return; // no evidence: empty ring

    final fill = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = strokeWidth
      ..strokeCap = StrokeCap.butt;
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      -math.pi / 2,
      2 * math.pi * progress.clamp(0.0, 1.0),
      false,
      fill,
    );
  }

  @override
  bool shouldRepaint(_GaugePainter old) =>
      old.progress != progress || old.color != color || old.indeterminate != indeterminate;
}
