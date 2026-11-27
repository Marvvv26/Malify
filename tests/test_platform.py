"""Smoke tests that exercise the real OS collectors (run on both Windows and Linux in CI)."""

from malify.malware.persistence import collect_autoruns
from malify.vuln import inventory


def test_collect_autoruns_runs():
    entries = collect_autoruns()
    assert isinstance(entries, list)


def test_inventory_runs():
    items = inventory.collect(include_python=True)
    assert any(i.source == "pypi" for i in items)
