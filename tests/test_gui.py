"""Headless GUI tests (skipped if PySide6 isn't installed)."""

import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from conftest import EICAR  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from malify.config import load_config  # noqa: E402
from malify.findings import Finding  # noqa: E402
from malify.gui.window import MainWindow  # noqa: E402
from malify.gui.workers import ScanOptions  # noqa: E402


@pytest.fixture
def window():
    app = QApplication.instance() or QApplication([])
    cfg = load_config()
    cfg.auto_update = False
    w = MainWindow(cfg, app)
    yield w, app
    w.quit_app()


def test_custom_scan_end_to_end(window, tmp_path):
    w, app = window
    (tmp_path / "eicar.com").write_bytes(EICAR)
    w.start_scan(ScanOptions("custom", [str(tmp_path)], True, False, False))
    import time
    deadline = time.time() + 30
    while w.scan_worker is not None and time.time() < deadline:
        app.processEvents()
        time.sleep(0.02)
    assert w.scan_worker is None
    assert any("EICAR" in f.detection for f in w.findings)
    # results persist across restarts
    assert (w.cfg.data_dir / "last_scan.json").exists()


def test_results_filter_and_actions(window):
    w, app = window
    w.findings = [
        Finding("vulnerability", "critical", "Chrome", "Google Chrome 1.0", "CVE-1",
                details={"software": "Google Chrome", "version": "1.0", "source": "nvd", "fixed_in": ["2.0"]}),
        Finding("heuristic", "informational", "packed", "C:/x.exe", "Heur.PE.HighEntropy"),
    ]
    w.filter_combo.setCurrentIndex(0)
    w.populate_results()
    assert w.table.rowCount() == 1           # informational hidden by default
    w.filter_combo.setCurrentIndex(1)
    assert w.table.rowCount() == 2
    w.table.selectRow(0)
    labels = [w.action_row.itemAt(i).widget().text() for i in range(w.action_row.count())
              if w.action_row.itemAt(i).widget()]
    assert "Update with winget" in labels and "Download page" in labels
    w.hide_finding(w.findings[0])
    assert w.table.rowCount() == 1


def test_all_pages_render(window):
    w, app = window
    for key in ("dashboard", "scan", "results", "quarantine", "settings"):
        w.navigate(key)
        app.processEvents()
    assert w.status_title.text()
