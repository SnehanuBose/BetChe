"""Modules/exports explorer, Capstone x86/x64 disassembler, and memory hex inspector."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from betche_core import (
    Disassembler,
    ExportInfo,
    ModuleInfo,
    ProcessSession,
    format_hex_dump,
)
from betche_ui.theme import get_mono_font


class InspectorPanel(QWidget):
    """Combined Modules & Exports browser, Disassembler, and Hex Dump inspector."""

    statusMessage = Signal(str)

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._session: ProcessSession | None = None
        self._disassembler: Disassembler | None = None
        self._modules: list[ModuleInfo] = []
        self._exports: list[ExportInfo] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)

        nav = QHBoxLayout()
        nav.addWidget(QLabel("Address / Symbol:"))
        self.addr_edit = QLineEdit()
        self.addr_edit.setPlaceholderText("e.g. kernel32.dll!GetCurrentProcessId or module+0x1000 or 0x7FF...")
        self.addr_edit.returnPressed.connect(self.inspect_current_address)
        nav.addWidget(self.addr_edit, 1)

        nav.addWidget(QLabel("Bytes:"))
        self.size_spin = QSpinBox()
        self.size_spin.setRange(16, 4096)
        self.size_spin.setValue(256)
        nav.addWidget(self.size_spin)

        self.go_btn = QPushButton("Inspect")
        self.go_btn.setObjectName("PrimaryBtn")
        self.go_btn.clicked.connect(self.inspect_current_address)
        nav.addWidget(self.go_btn)

        self.refresh_mods_btn = QPushButton("Refresh Modules")
        self.refresh_mods_btn.clicked.connect(self.refresh_modules)
        nav.addWidget(self.refresh_mods_btn)
        root.addLayout(nav)

        main_split = QSplitter(Qt.Orientation.Horizontal)
        root.addWidget(main_split, 1)

        # Left: Modules + Exports vertical split
        left_split = QSplitter(Qt.Orientation.Vertical)

        mod_box = QWidget()
        mod_layout = QVBoxLayout(mod_box)
        mod_layout.setContentsMargins(0, 0, 4, 0)
        self.mod_filter = QLineEdit()
        self.mod_filter.setPlaceholderText("Filter loaded modules...")
        self.mod_filter.textChanged.connect(self._render_modules)
        mod_layout.addWidget(self.mod_filter)

        self.mod_table = QTableWidget(0, 3)
        self.mod_table.setHorizontalHeaderLabels(["Module", "Base", "Size"])
        self.mod_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.mod_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.mod_table.setAlternatingRowColors(True)
        self.mod_table.verticalHeader().setVisible(False)
        self.mod_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.mod_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.mod_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.mod_table.itemSelectionChanged.connect(self._on_module_selected)
        mod_layout.addWidget(self.mod_table, 1)

        exp_box = QWidget()
        exp_layout = QVBoxLayout(exp_box)
        exp_layout.setContentsMargins(0, 0, 4, 0)
        self.exp_filter = QLineEdit()
        self.exp_filter.setPlaceholderText("Filter exports of selected module...")
        self.exp_filter.textChanged.connect(self._render_exports)
        exp_layout.addWidget(self.exp_filter)

        self.exp_table = QTableWidget(0, 3)
        self.exp_table.setHorizontalHeaderLabels(["Export", "Ord", "Address"])
        self.exp_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.exp_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.exp_table.setAlternatingRowColors(True)
        self.exp_table.verticalHeader().setVisible(False)
        self.exp_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.exp_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.exp_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.exp_table.itemDoubleClicked.connect(self._on_export_double_clicked)
        exp_layout.addWidget(self.exp_table, 1)

        left_split.addWidget(mod_box)
        left_split.addWidget(exp_box)

        # Right: Disassembly + Hex Dump tabs
        self.view_tabs = QTabWidget()

        self.disasm_table = QTableWidget(0, 5)
        self.disasm_table.setHorizontalHeaderLabels(["Address", "Bytes", "Mnemonic", "Operands", "Annotation"])
        self.disasm_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.disasm_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.disasm_table.setAlternatingRowColors(True)
        self.disasm_table.verticalHeader().setVisible(False)
        self.disasm_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.disasm_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.disasm_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.disasm_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.disasm_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.disasm_table.setColumnWidth(3, 220)

        self.hex_view = QPlainTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(get_mono_font(10))

        self.view_tabs.addTab(self.disasm_table, "Disassembly (x86/x64)")
        self.view_tabs.addTab(self.hex_view, "Hex Dump")

        main_split.addWidget(left_split)
        main_split.addWidget(self.view_tabs)
        main_split.setStretchFactor(0, 1)
        main_split.setStretchFactor(1, 2)

    def set_session(self, session: ProcessSession | None) -> None:
        self._session = session
        self._disassembler = Disassembler(session) if (session and session.is_open) else None
        self._modules = []
        self._exports = []
        self.mod_table.setRowCount(0)
        self.exp_table.setRowCount(0)
        self.disasm_table.setRowCount(0)
        self.hex_view.clear()
        if session and session.is_open:
            self.refresh_modules()

    def refresh_modules(self) -> None:
        if self._session is None or not self._session.is_open:
            return
        try:
            self._modules = self._session.get_modules(refresh=True)
            self._render_modules()
        except Exception as exc:
            self.statusMessage.emit(f"Module enumeration error: {exc}")

    def _render_modules(self) -> None:
        needle = self.mod_filter.text().strip().lower()
        mods = [m for m in self._modules if not needle or needle in m.name.lower()]
        mono = get_mono_font(9)
        self.mod_table.setRowCount(len(mods))
        for row, m in enumerate(mods):
            n_item = QTableWidgetItem(m.name)
            n_item.setData(Qt.ItemDataRole.UserRole, m)
            b_item = QTableWidgetItem(f"0x{m.base_address:012X}")
            b_item.setFont(mono)
            s_item = QTableWidgetItem(f"0x{m.size:X}")
            s_item.setFont(mono)
            self.mod_table.setItem(row, 0, n_item)
            self.mod_table.setItem(row, 1, b_item)
            self.mod_table.setItem(row, 2, s_item)

    def _on_module_selected(self) -> None:
        row = self.mod_table.currentRow()
        if row < 0 or self._session is None or not self._session.is_open:
            return
        mod_item = self.mod_table.item(row, 0)
        if mod_item is None:
            return
        mod: ModuleInfo = mod_item.data(Qt.ItemDataRole.UserRole)
        try:
            self._exports = self._session.get_module_exports(mod)
            self._render_exports()
        except Exception as exc:
            self.statusMessage.emit(f"Export parsing failed: {exc}")

    def _render_exports(self) -> None:
        needle = self.exp_filter.text().strip().lower()
        exps = [e for e in self._exports if not needle or needle in e.name.lower()]
        display = exps[:2000]
        mono = get_mono_font(9)
        self.exp_table.setRowCount(len(display))
        for row, exp in enumerate(display):
            n_item = QTableWidgetItem(exp.name)
            n_item.setData(Qt.ItemDataRole.UserRole, exp)
            o_item = QTableWidgetItem(str(exp.ordinal))
            o_item.setFont(mono)
            a_item = QTableWidgetItem(exp.forwarded_to or f"0x{exp.address:012X}")
            a_item.setFont(mono)
            self.exp_table.setItem(row, 0, n_item)
            self.exp_table.setItem(row, 1, o_item)
            self.exp_table.setItem(row, 2, a_item)

    def _on_export_double_clicked(self, item: QTableWidgetItem) -> None:
        exp_item = self.exp_table.item(item.row(), 0)
        if exp_item is None:
            return
        exp: ExportInfo = exp_item.data(Qt.ItemDataRole.UserRole)
        if exp.forwarded_to:
            self.statusMessage.emit(f"{exp.full_name} is forwarded to {exp.forwarded_to}")
            return
        self.inspect_address(exp.full_name, show_hex=False)

    def inspect_address(self, addr_or_expr: int | str, *, show_hex: bool = False) -> None:
        text = f"0x{addr_or_expr:X}" if isinstance(addr_or_expr, int) else str(addr_or_expr)
        self.addr_edit.setText(text)
        self.view_tabs.setCurrentIndex(1 if show_hex else 0)
        self.inspect_current_address()

    def inspect_current_address(self) -> None:
        if self._session is None or not self._session.is_open or self._disassembler is None:
            return
        expr = self.addr_edit.text().strip()
        if not expr:
            return
        byte_count = self.size_spin.value()
        try:
            resolved = self._session.resolve_symbol(expr)
            raw = self._session.read_bytes(resolved, byte_count, allow_partial=True)
            self.hex_view.setPlainText(format_hex_dump(raw, resolved))

            insns = self._disassembler.disassemble(resolved, byte_count=byte_count)
            mono = get_mono_font(9)
            self.disasm_table.setRowCount(len(insns))
            for row, insn in enumerate(insns):
                a_it = QTableWidgetItem(f"0x{insn.address:012X}")
                a_it.setFont(mono)
                a_it.setForeground(QColor("#38bdf8"))

                b_it = QTableWidgetItem(insn.bytes_hex)
                b_it.setFont(mono)
                b_it.setForeground(QColor("#94a3b8"))

                m_it = QTableWidgetItem(insn.mnemonic)
                m_it.setFont(mono)
                m_it.setForeground(QColor("#fbbf24"))

                o_it = QTableWidgetItem(insn.op_str)
                o_it.setFont(mono)

                ann = insn.target_symbol or insn.symbol
                s_it = QTableWidgetItem(ann)
                s_it.setForeground(QColor("#34d399"))

                self.disasm_table.setItem(row, 0, a_it)
                self.disasm_table.setItem(row, 1, b_it)
                self.disasm_table.setItem(row, 2, m_it)
                self.disasm_table.setItem(row, 3, o_it)
                self.disasm_table.setItem(row, 4, s_it)

            self.statusMessage.emit(f"Inspected 0x{resolved:X} ({len(insns)} instructions)")
        except Exception as exc:
            self.statusMessage.emit(f"Inspect failed: {exc}")
