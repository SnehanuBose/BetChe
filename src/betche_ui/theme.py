"""Modern dark-mode QSS stylesheet and typography helpers for BetChe UI."""

from __future__ import annotations

from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

MONO_FONT_FAMILIES = ["Cascadia Mono", "Consolas", "DejaVu Sans Mono", "Courier New"]


def get_mono_font(point_size: int = 10) -> QFont:
    font = QFont()
    font.setFamilies(MONO_FONT_FAMILIES)
    font.setPointSize(point_size)
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font


DARK_QSS = """
QWidget {
    background-color: #111318;
    color: #e6edf3;
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 10pt;
}

QMainWindow, QDialog {
    background-color: #111318;
}

QGroupBox {
    background-color: #171a22;
    border: 1px solid #282e3d;
    border-radius: 6px;
    margin-top: 10px;
    padding: 10px 8px 8px 8px;
    font-weight: 600;
    color: #cbd5e1;
}

QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
    color: #38bdf8;
}

QToolBar {
    background-color: #151821;
    border-bottom: 1px solid #262c3a;
    spacing: 8px;
    padding: 6px 10px;
}

QStatusBar {
    background-color: #151821;
    border-top: 1px solid #262c3a;
    color: #94a3b8;
}

QTabWidget::pane {
    border: 1px solid #262c3a;
    background-color: #14171f;
    border-radius: 4px;
}

QTabBar::tab {
    background-color: #191d27;
    color: #94a3b8;
    border: 1px solid #262c3a;
    border-bottom: none;
    padding: 7px 16px;
    margin-right: 3px;
    border-top-left-radius: 5px;
    border-top-right-radius: 5px;
    font-weight: 500;
}

QTabBar::tab:selected {
    background-color: #14171f;
    color: #38bdf8;
    border-top: 2px solid #38bdf8;
    font-weight: 600;
}

QTabBar::tab:hover:!selected {
    background-color: #202533;
    color: #e2e8f0;
}

QPushButton {
    background-color: #212634;
    color: #e6edf3;
    border: 1px solid #323a4d;
    border-radius: 5px;
    padding: 5px 12px;
    font-weight: 500;
}

QPushButton:hover {
    background-color: #2a3142;
    border-color: #475569;
}

QPushButton:pressed {
    background-color: #1b202c;
}

QPushButton:disabled {
    background-color: #161922;
    color: #525c70;
    border-color: #222734;
}

QPushButton#PrimaryBtn {
    background-color: #0284c7;
    border-color: #0ea5e9;
    color: #ffffff;
    font-weight: 600;
}

QPushButton#PrimaryBtn:hover {
    background-color: #0ea5e9;
}

QPushButton#PrimaryBtn:disabled {
    background-color: #162634;
    border-color: #1e3346;
    color: #5b7285;
}

QPushButton#AccentBtn {
    background-color: #059669;
    border-color: #10b981;
    color: #ffffff;
    font-weight: 600;
}

QPushButton#AccentBtn:hover {
    background-color: #10b981;
}

QPushButton#AccentBtn:disabled {
    background-color: #132521;
    border-color: #1a332d;
    color: #4f6b64;
}

QPushButton#DangerBtn {
    background-color: #991b1b;
    border-color: #dc2626;
    color: #fee2e2;
}

QPushButton#DangerBtn:hover {
    background-color: #b91c1c;
}

QPushButton#DangerBtn:disabled {
    background-color: #241618;
    border-color: #362023;
    color: #6b4e52;
}

QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit {
    background-color: #0d0f14;
    color: #e6edf3;
    border: 1px solid #2b3242;
    border-radius: 4px;
    padding: 4px 7px;
    selection-background-color: #0369a1;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {
    border-color: #38bdf8;
}

QLineEdit:disabled, QComboBox:disabled {
    background-color: #151820;
    color: #5b657a;
}

QComboBox::drop-down {
    border: none;
    width: 20px;
}

QComboBox QAbstractItemView {
    background-color: #161a23;
    color: #e6edf3;
    border: 1px solid #334155;
    selection-background-color: #0369a1;
}

QTableView, QTableWidget, QTreeView {
    background-color: #0e1015;
    alternate-background-color: #13161e;
    color: #e6edf3;
    gridline-color: #1f2430;
    border: 1px solid #262c3a;
    border-radius: 4px;
    selection-background-color: #164e63;
    selection-color: #f8fafc;
}

QHeaderView::section {
    background-color: #191d27;
    color: #94a3b8;
    border: none;
    border-right: 1px solid #262c3a;
    border-bottom: 1px solid #262c3a;
    padding: 5px 8px;
    font-weight: 600;
}

QCheckBox {
    spacing: 6px;
    color: #cbd5e1;
}

QCheckBox::indicator {
    width: 15px;
    height: 15px;
    border-radius: 3px;
    border: 1px solid #475569;
    background-color: #0d0f14;
}

QCheckBox::indicator:checked {
    background-color: #0ea5e9;
    border-color: #38bdf8;
}

QCheckBox::indicator:disabled {
    border-color: #2c3342;
    background-color: #151820;
}

QCheckBox::indicator:checked:disabled {
    background-color: #1d4054;
    border-color: #26546e;
}

QCheckBox:disabled {
    color: #5b657a;
}

QProgressBar {
    background-color: #0d0f14;
    border: 1px solid #262c3a;
    border-radius: 4px;
    text-align: center;
    color: #e2e8f0;
    height: 16px;
}

QProgressBar::chunk {
    background-color: #0ea5e9;
    border-radius: 3px;
}

QSplitter::handle {
    background-color: #232836;
}

QSplitter::handle:hover {
    background-color: #38bdf8;
}

QScrollBar:vertical {
    background-color: #0e1015;
    width: 11px;
    margin: 0;
}

QScrollBar::handle:vertical {
    background-color: #2d3548;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::handle:vertical:hover {
    background-color: #475569;
}

QScrollBar:horizontal {
    background-color: #0e1015;
    height: 11px;
    margin: 0;
}

QScrollBar::handle:horizontal {
    background-color: #2d3548;
    border-radius: 5px;
    min-width: 24px;
}

QScrollBar::add-line, QScrollBar::sub-line {
    height: 0;
    width: 0;
}
"""


def apply_dark_theme(app: QApplication) -> None:
    """Apply dark Fusion palette and BetChe QSS stylesheet."""
    app.setStyle("Fusion")
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor("#111318"))
    palette.setColor(QPalette.ColorRole.WindowText, QColor("#e6edf3"))
    palette.setColor(QPalette.ColorRole.Base, QColor("#0e1015"))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#13161e"))
    palette.setColor(QPalette.ColorRole.Text, QColor("#e6edf3"))
    palette.setColor(QPalette.ColorRole.Button, QColor("#212634"))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor("#e6edf3"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor("#0369a1"))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    app.setPalette(palette)
    app.setStyleSheet(DARK_QSS)
