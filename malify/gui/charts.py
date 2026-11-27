"""Small hand-drawn charts (no QtCharts dependency)."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget


def grade_colour(t, value: int) -> str:
    return t.ok if value >= 75 else (t.warn if value >= 55 else t.danger)


class ScoreRing(QWidget):
    """Circular gauge showing the 0-100 security score."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.value: int | None = None
        self.theme = None
        self.setFixedSize(96, 96)

    def set_value(self, value: int | None, theme) -> None:
        self.value, self.theme = value, theme
        self.update()

    def paintEvent(self, _):  # noqa: N802
        if not self.theme:
            return
        t = self.theme
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(6, 6, self.width() - 12, self.height() - 12)
        p.setPen(QPen(QColor(t.border), 9, Qt.SolidLine, Qt.RoundCap))
        p.drawArc(r, 0, 360 * 16)
        if self.value is not None:
            col = QColor(grade_colour(t, self.value))
            p.setPen(QPen(col, 9, Qt.SolidLine, Qt.RoundCap))
            p.drawArc(r, 90 * 16, -int(360 * 16 * self.value / 100))
            p.setPen(QColor(t.text))
            f = QFont(self.font())
            f.setPointSize(20)
            f.setBold(True)
            p.setFont(f)
            p.drawText(r, Qt.AlignCenter, str(self.value))
        else:
            p.setPen(QColor(t.text_muted))
            p.drawText(r, Qt.AlignCenter, "–")


class HistoryChart(QWidget):
    """Score over time (line) with findings per scan (bars)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.entries: list[dict] = []
        self.theme = None
        self.setMinimumHeight(170)

    def set_data(self, entries: list[dict], theme) -> None:
        self.entries = [e for e in entries if e.get("ts") and e.get("score") is not None][-30:]
        self.theme = theme
        self.update()

    def paintEvent(self, _):  # noqa: N802
        t = self.theme
        if not t:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        left, right, top, bottom = 36, 12, 10, 24
        w, h = self.width() - left - right, self.height() - top - bottom
        small = QFont(self.font())
        small.setPointSizeF(max(7.5, self.font().pointSizeF() - 1.5))
        p.setFont(small)
        # grid + y labels
        for v in (0, 50, 100):
            y = top + h - h * v / 100
            p.setPen(QPen(QColor(t.border), 1, Qt.DashLine if v else Qt.SolidLine))
            p.drawLine(QPointF(left, y), QPointF(left + w, y))
            p.setPen(QColor(t.text_muted))
            p.drawText(QRectF(0, y - 8, left - 6, 16), Qt.AlignRight | Qt.AlignVCenter, str(v))
        if not self.entries:
            p.setPen(QColor(t.text_muted))
            p.drawText(QRectF(left, top, w, h), Qt.AlignCenter, "Your score history appears here after a few scans")
            return
        n = len(self.entries)
        step = w / max(n, 1)
        max_findings = max((sum(e.get("severity", {}).get(s, 0) for s in ("critical", "high", "medium"))
                            for e in self.entries), default=0) or 1
        bar_col = QColor(t.warn)
        bar_col.setAlpha(90)
        pts = []
        for i, e in enumerate(self.entries):
            x = left + step * i + step / 2
            important = sum(e.get("severity", {}).get(s, 0) for s in ("critical", "high", "medium"))
            bh = (h * 0.45) * important / max_findings
            if important:
                p.fillRect(QRectF(x - min(10, step * 0.3), top + h - bh, min(20, step * 0.6), bh), bar_col)
            pts.append(QPointF(x, top + h - h * e["score"] / 100))
        path = QPainterPath(pts[0])
        for pt in pts[1:]:
            path.lineTo(pt)
        p.setPen(QPen(QColor(t.accent), 2.5))
        p.drawPath(path)
        for pt, e in zip(pts, self.entries, strict=True):
            p.setBrush(QColor(grade_colour(t, e["score"])))
            p.setPen(QPen(QColor(t.surface), 1.5))
            p.drawEllipse(pt, 4.5, 4.5)
        # x labels: first, middle, last
        p.setPen(QColor(t.text_muted))
        for i in sorted({0, n // 2, n - 1}):
            x = left + step * i + step / 2
            label = datetime.fromtimestamp(self.entries[i]["ts"]).strftime("%d %b")
            p.drawText(QRectF(x - 40, top + h + 4, 80, 16), Qt.AlignCenter, label)
