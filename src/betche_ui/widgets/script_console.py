"""Built-in Python scripting console bound to live BetChe SDK session."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from betche_core import ScriptingEngine
from betche_ui.theme import get_mono_font

_TEMPLATES: dict[str, str] = {
    "Select Template...": "",
    "List Loaded Modules": (
        "for m in modules()[:15]:\n"
        "    print(f'{m.name:28s} base=0x{m.base_address:012X} size=0x{m.size:X}')"
    ),
    "Scan & Print Top Hits": (
        "hits = scan(100, 'int32', 'exact')\n"
        "print('Hits:', hits)\n"
        "for r in results(10):\n"
        "    print(f'0x{r.address:012X} = {r.value} ({r.region_label})')"
    ),
    "Disassemble Export": (
        "for insn in disasm('kernel32.dll!GetTickCount64', 10):\n"
        "    print(f'0x{insn.address:012X}  {insn.mnemonic:8s} {insn.op_str}')"
    ),
    "Watch & Freeze Address": (
        "# Replace 0x... with your target address\n"
        "# entry = watch(0x7FF600000000, 'int32', 'FrozenHP', freeze=True, freeze_value=999)\n"
        "print('Watchlist count:', len(watchlist))"
    ),
}


class ScriptConsolePanel(QWidget):
    """Interactive Python editor and output log using ScriptingEngine."""

    watchlistChanged = Signal()
    statusMessage = Signal(str)

    def __init__(self, engine: ScriptingEngine, parent: Any = None) -> None:
        super().__init__(parent)
        self.engine = engine
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Python Scripting Console"))
        bar.addStretch(1)

        self.template_combo = QComboBox()
        for name in _TEMPLATES:
            self.template_combo.addItem(name)
        self.template_combo.currentTextChanged.connect(self._load_template)
        bar.addWidget(self.template_combo)

        self.run_btn = QPushButton("Run Script (Ctrl+Enter)")
        self.run_btn.setObjectName("PrimaryBtn")
        self.run_btn.clicked.connect(self.run_script)
        bar.addWidget(self.run_btn)

        self.clear_btn = QPushButton("Clear Output")
        self.clear_btn.clicked.connect(lambda: self.output_edit.clear())
        bar.addWidget(self.clear_btn)
        layout.addLayout(bar)

        splitter = QSplitter(Qt.Orientation.Vertical)
        mono = get_mono_font(10)

        self.editor = QPlainTextEdit()
        self.editor.setFont(mono)
        self.editor.setPlaceholderText(
            "# Built-in helpers: session, watchlist, scanner, read(addr, type), write(addr, val, type),\n"
            "# scan(val, type, mode), next_scan(val, mode), results(), watch(addr, type, label, freeze=True),\n"
            "# disasm(addr, count), modules(), exports(mod)\n"
        )
        self.editor.setPlainText(
            "print('Attached:', session.process_name if session else 'None')\n"
            "print('Watchlist entries:', len(watchlist))"
        )

        self.output_edit = QPlainTextEdit()
        self.output_edit.setReadOnly(True)
        self.output_edit.setFont(mono)

        splitter.addWidget(self.editor)
        splitter.addWidget(self.output_edit)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)

        shortcut = QShortcut(QKeySequence("Ctrl+Return"), self.editor)
        shortcut.activated.connect(self.run_script)

    def _load_template(self, name: str) -> None:
        code = _TEMPLATES.get(name, "")
        if code:
            self.editor.setPlainText(code)

    def run_script(self) -> None:
        code = self.editor.toPlainText()
        if not code.strip():
            return
        res = self.engine.run(code)
        self.output_edit.appendPlainText(">>> [Run]")
        if res.stdout:
            self.output_edit.appendPlainText(res.stdout.rstrip("\n"))
        if res.stderr:
            self.output_edit.appendPlainText(res.stderr.rstrip("\n"))
        if res.success:
            self.statusMessage.emit("Script executed successfully")
        else:
            self.statusMessage.emit("Script raised an exception")
        self.watchlistChanged.emit()
