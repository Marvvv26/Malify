"""Light/dark themes that follow the Windows setting (or a manual override)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication, QPalette


@dataclass(frozen=True)
class Theme:
    name: str
    bg: str           # window background
    surface: str      # cards / panels
    surface_alt: str  # table alternate rows, inputs
    sidebar: str
    border: str
    text: str
    text_muted: str
    accent: str
    accent_text: str
    ok: str
    warn: str
    danger: str


LIGHT = Theme("light", bg="#f3f4f7", surface="#ffffff", surface_alt="#f7f8fa", sidebar="#e9ecf2",
              border="#dde1e8", text="#1b1f27", text_muted="#5d6573", accent="#2563eb", accent_text="#ffffff",
              ok="#15803d", warn="#b45309", danger="#c62828")
DARK = Theme("dark", bg="#15171c", surface="#1e2128", surface_alt="#23272f", sidebar="#101216",
             border="#2e333d", text="#e8eaef", text_muted="#9aa3b2", accent="#4f8cff", accent_text="#ffffff",
             ok="#34c27a", warn="#f0a43a", danger="#ff5a5f")

SEVERITY_COLOURS = {
    "critical": ("#b00020", "#ffffff"),
    "high": ("#e5484d", "#ffffff"),
    "medium": ("#f5a524", "#1b1f27"),
    "low": ("#3b82f6", "#ffffff"),
    "informational": ("#7b8494", "#ffffff"),
}


def system_is_dark() -> bool:
    hints = QGuiApplication.styleHints()
    try:
        return hints.colorScheme() == Qt.ColorScheme.Dark
    except AttributeError:  # Qt < 6.5
        return QGuiApplication.palette().color(QPalette.Window).lightness() < 128


def resolve(setting: str) -> Theme:
    if setting == "dark":
        return DARK
    if setting == "light":
        return LIGHT
    return DARK if system_is_dark() else LIGHT


def palette(t: Theme) -> QPalette:
    p = QPalette()
    c = QColor
    p.setColor(QPalette.Window, c(t.bg))
    p.setColor(QPalette.WindowText, c(t.text))
    p.setColor(QPalette.Base, c(t.surface))
    p.setColor(QPalette.AlternateBase, c(t.surface_alt))
    p.setColor(QPalette.Text, c(t.text))
    p.setColor(QPalette.Button, c(t.surface))
    p.setColor(QPalette.ButtonText, c(t.text))
    p.setColor(QPalette.Highlight, c(t.accent))
    p.setColor(QPalette.HighlightedText, c(t.accent_text))
    p.setColor(QPalette.ToolTipBase, c(t.surface))
    p.setColor(QPalette.ToolTipText, c(t.text))
    p.setColor(QPalette.PlaceholderText, c(t.text_muted))
    p.setColor(QPalette.Link, c(t.accent))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        p.setColor(QPalette.Disabled, role, c(t.text_muted))
    return p


ASSETS = Path(__file__).resolve().parent / "assets"


def stylesheet(t: Theme) -> str:
    check = (ASSETS / "check.svg").as_posix()
    arrow = (ASSETS / f"arrow-{t.name}.svg").as_posix()
    return f"""
* {{ font-family: "Segoe UI Variable Text", "Segoe UI", "Inter", sans-serif; font-size: 10pt; }}
QMainWindow, QWidget#Page {{ background: {t.bg}; }}
QWidget#Sidebar {{ background: {t.sidebar}; border-right: 1px solid {t.border}; }}
QLabel#Brand {{ font-size: 15pt; font-weight: 700; color: {t.text}; }}
QPushButton#Nav {{
    text-align: left; padding: 10px 14px; border: none; border-radius: 8px;
    color: {t.text_muted}; background: transparent; font-size: 10.5pt;
}}
QPushButton#Nav:hover {{ background: {t.surface_alt}; color: {t.text}; }}
QPushButton#Nav:checked {{ background: {t.surface}; color: {t.text}; font-weight: 600;
    border-left: 3px solid {t.accent}; }}
QLabel#H1 {{ font-size: 18pt; font-weight: 700; }}
QLabel#H2 {{ font-size: 12pt; font-weight: 600; }}
QLabel#Muted {{ color: {t.text_muted}; }}
QLabel#Big {{ font-size: 22pt; font-weight: 700; }}
QFrame#Card {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 12px; }}
QPushButton {{
    padding: 7px 14px; border-radius: 7px; border: 1px solid {t.border};
    background: {t.surface}; color: {t.text};
}}
QPushButton:hover {{ border-color: {t.accent}; }}
QPushButton:disabled {{ color: {t.text_muted}; background: {t.surface_alt}; }}
QPushButton#Primary {{ background: {t.accent}; color: {t.accent_text}; border: none; font-weight: 600; }}
QPushButton#Primary:hover {{ background: {QColor(t.accent).lighter(112).name()}; }}
QPushButton#Primary:disabled {{ background: {t.border}; color: {t.text_muted}; }}
QPushButton#Hero {{ background: {t.accent}; color: {t.accent_text}; border: none; font-weight: 700;
    font-size: 13pt; padding: 14px 34px; border-radius: 10px; }}
QPushButton#Hero:hover {{ background: {QColor(t.accent).lighter(112).name()}; }}
QPushButton#Danger {{ background: {t.danger}; color: #ffffff; border: none; font-weight: 600; }}
QProgressBar {{ border: none; border-radius: 6px; background: {t.surface_alt}; height: 12px;
    text-align: center; color: transparent; }}
QProgressBar::chunk {{ border-radius: 6px; background: {t.accent}; }}
QTableWidget, QListWidget, QTextBrowser, QPlainTextEdit {{
    background: {t.surface}; border: 1px solid {t.border}; border-radius: 10px;
    gridline-color: transparent; selection-background-color: {QColor(t.accent).name()};
}}
QHeaderView::section {{ background: {t.surface_alt}; color: {t.text_muted}; border: none;
    border-bottom: 1px solid {t.border}; padding: 8px 6px; font-weight: 600; }}
QTableWidget::item {{ padding: 4px; }}
QLineEdit, QComboBox, QSpinBox {{ padding: 6px 8px; border: 1px solid {t.border}; border-radius: 7px;
    background: {t.surface_alt}; color: {t.text}; }}
QComboBox QAbstractItemView {{ background: {t.surface}; color: {t.text};
    selection-background-color: {t.accent}; }}
QComboBox {{ padding-right: 28px; min-width: 120px; }}
QComboBox::drop-down {{ border: none; width: 26px; subcontrol-origin: padding; subcontrol-position: center right; }}
QComboBox::down-arrow {{ image: url("{arrow}"); width: 12px; height: 12px; }}
QCheckBox, QRadioButton {{ spacing: 8px; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 16px; height: 16px; border: 1.5px solid {t.text_muted};
    background: {t.surface_alt}; }}
QCheckBox::indicator {{ border-radius: 4px; }}
QRadioButton::indicator {{ border-radius: 9px; }}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {t.accent}; }}
QCheckBox::indicator:checked {{ background: {t.accent}; border-color: {t.accent}; image: url("{check}"); }}
QRadioButton::indicator:checked {{ border: 1.5px solid {t.accent};
    background: qradialgradient(cx:0.5, cy:0.5, radius:0.5, fx:0.5, fy:0.5,
        stop:0 {t.accent}, stop:0.45 {t.accent}, stop:0.55 {t.surface_alt}, stop:1 {t.surface_alt}); }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {t.border}; border-radius: 4px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {t.text_muted}; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {t.border}; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QSplitter::handle {{ background: transparent; height: 8px; }}
QStatusBar {{ color: {t.text_muted}; }}
QScrollArea {{ border: none; background: transparent; }}
QToolTip {{ background: {t.surface}; color: {t.text}; border: 1px solid {t.border}; padding: 4px; }}
"""
