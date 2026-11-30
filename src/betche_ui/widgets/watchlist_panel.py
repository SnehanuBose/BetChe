"""Persistent Watchlist / Address Table panel with inline editing, freezing, and JSON I/O."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QStyledItemDelegate,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from betche_core import (
    FreezeManager,
    PointerChain,
    ProcessSession,
    ValueType,
    WatchEntry,
    Watchlist,
    parse_value_type,
)
from betche_ui.models import WatchlistModel

_TYPE_CHOICES = [vt.value for vt in ValueType]


class _TypeComboDelegate(QStyledItemDelegate):
    """Inline combo editor for changing a WatchEntry's ValueType."""

    def createEditor(self, parent: QWidget, option: Any, index: Any) -> QWidget:
        combo = QComboBox(parent)
        combo.addItems(_TYPE_CHOICES)
        return combo

    def setEditorData(self, editor: QWidget, index: Any) -> None:
        assert isinstance(editor, QComboBox)
        cur = str(index.data(Qt.ItemDataRole.EditRole) or "int32")
        idx = editor.findText(cur)
        if idx >= 0:
            editor.setCurrentIndex(idx)

    def setModelData(self, editor: QWidget, model: Any, index: Any) -> None:
        assert isinstance(editor, QComboBox)
        model.setData(index, editor.currentText(), Qt.ItemDataRole.EditRole)


class AddAddressDialog(QDialog):
    """Dialog for manually adding a direct address, symbol, or pointer chain."""

    def __init__(self, session: ProcessSession | None, parent: Any = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add Address / Pointer to Watchlist")
        self.resize(480, 260)
        self._session = session

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.label_edit = QLineEdit("Custom Watch")
        self.addr_edit = QLineEdit()
        self.addr_edit.setPlaceholderText("e.g. 0x7FF600123456 or game.exe+0x1234")
        self.offsets_edit = QLineEdit()
        self.offsets_edit.setPlaceholderText("Optional pointer offsets: e.g. 0x18, 0x30, 0x8")

        self.type_combo = QComboBox()
        self.type_combo.addItems(_TYPE_CHOICES)
        self.type_combo.setCurrentText(ValueType.INT32.value)

        form.addRow("Label:", self.label_edit)
        form.addRow("Base Address / Symbol:", self.addr_edit)
        form.addRow("Pointer Offsets (hex/dec):", self.offsets_edit)
        form.addRow("Value Type:", self.type_combo)
        layout.addLayout(form)

        note = QLabel("Leave Pointer Offsets blank for a direct address or symbol.")
        note.setStyleSheet("color: #94a3b8;")
        layout.addWidget(note)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def build_spec(self) -> tuple[str, ValueType, int | None, PointerChain | None]:
        label = self.label_edit.text().strip() or "Watch"
        vtype = parse_value_type(self.type_combo.currentText())
        raw_base = self.addr_edit.text().strip()
        if not raw_base:
            raise ValueError("Address or symbol cannot be empty")

        raw_offs = self.offsets_edit.text().strip()
        offsets: tuple[int, ...] = ()
        if raw_offs:
            offsets = tuple(
                int(tok.strip(), 0) for tok in raw_offs.split(",") if tok.strip()
            )

        # Parse module+offset if specified
        if offsets:
            if "+" in raw_base and not raw_base.lower().startswith("0x"):
                mod_part, off_part = raw_base.rsplit("+", 1)
                mod_name = mod_part.strip().strip('"').strip("'")
                base_off = int(off_part.strip(), 0)
                return label, vtype, None, PointerChain(module=mod_name, base_offset=base_off, offsets=offsets)
            if self._session and self._session.is_open:
                base_addr = self._session.resolve_symbol(raw_base)
            else:
                base_addr = int(raw_base, 16) if not raw_base.lower().startswith("0x") else int(raw_base, 16)
            return label, vtype, None, PointerChain(base_address=base_addr, offsets=offsets)

        if self._session and self._session.is_open:
            addr = self._session.resolve_symbol(raw_base)
        else:
            addr = int(raw_base, 16)
        return label, vtype, addr, None


class WatchlistPanel(QWidget):
    """Persistent address table UI with live polling, freezing, inline edit, and JSON save/load."""

    pointerScanRequested = Signal(object)  # 64-bit address int
    disassembleRequested = Signal(object)  # 64-bit address int
    statusMessage = Signal(str)

    def __init__(
        self,
        watchlist: Watchlist,
        freeze_manager: FreezeManager,
        parent: Any = None,
    ) -> None:
        super().__init__(parent)
        self.watchlist = watchlist
        self.freeze_manager = freeze_manager
        self._session: ProcessSession | None = None

        self.model = WatchlistModel(watchlist, self)
        self.model.statusMessage.connect(self.statusMessage)
        self._build_ui()

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(250)
        self._refresh_timer.timeout.connect(self.refresh_live)
        self._refresh_timer.start()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 4, 6, 6)

        bar = QHBoxLayout()
        title = QLabel("Address Table / Watchlist")
        title.setStyleSheet("font-weight: 600; color: #38bdf8;")
        bar.addWidget(title)
        bar.addStretch(1)

        self.add_btn = QPushButton("+ Add Address")
        self.add_btn.clicked.connect(self._open_add_dialog)

        self.ptr_scan_btn = QPushButton("Pointer Scan")
        self.ptr_scan_btn.clicked.connect(self._pointer_scan_selected)

        self.remove_btn = QPushButton("Remove")
        self.remove_btn.clicked.connect(self.remove_selected)

        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self.clear_all)

        self.save_btn = QPushButton("Save JSON")
        self.save_btn.clicked.connect(self._save_json_dialog)

        self.load_btn = QPushButton("Load JSON")
        self.load_btn.clicked.connect(self._load_json_dialog)

        for btn in (
            self.add_btn,
            self.ptr_scan_btn,
            self.remove_btn,
            self.clear_btn,
            self.save_btn,
            self.load_btn,
        ):
            bar.addWidget(btn)
        layout.addLayout(bar)

        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.DoubleClicked
            | QAbstractItemView.EditTrigger.EditKeyPressed
        )
        self.table.setItemDelegateForColumn(WatchlistModel.COL_TYPE, _TypeComboDelegate(self.table))
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setColumnWidth(1, 150)
        self.table.setColumnWidth(4, 140)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_context_menu)
        layout.addWidget(self.table, 1)

    def set_session(self, session: ProcessSession | None) -> None:
        self._session = session
        self.model.set_session(session)
        self.refresh_live()

    def add_entry_from_scan(self, item: Any, label: str | None = None) -> WatchEntry:
        entry = self.watchlist.add_address(
            item.address,
            item.value_type,
            label=label or f"Watch_{item.address:X}",
        )
        self.watchlist.refresh_all(self._session)
        self.model.sync_structure()
        self.statusMessage.emit(f"Added 0x{item.address:X} to watchlist")
        return entry

    def add_pointer_entry(
        self,
        chain: PointerChain,
        value_type: ValueType = ValueType.INT32,
        label: str = "Pointer Watch",
    ) -> WatchEntry:
        entry = self.watchlist.add_pointer(chain, value_type, label=label)
        self.watchlist.refresh_all(self._session)
        self.model.sync_structure()
        self.statusMessage.emit(f"Added pointer {chain.format()} to watchlist")
        return entry

    def refresh_live(self) -> None:
        if self.table.state() == QAbstractItemView.State.EditingState:
            return
        self.watchlist.refresh_all(self._session)
        self.model.refresh_values()

    def _selected_entries(self) -> list[WatchEntry]:
        rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        entries: list[WatchEntry] = []
        for r in rows:
            e = self.model.entry_at(r)
            if e is not None:
                entries.append(e)
        return entries

    def remove_selected(self) -> None:
        entries = self._selected_entries()
        if not entries:
            return
        for e in entries:
            self.watchlist.remove(e.entry_id)
        self.model.sync_structure()

    def clear_all(self) -> None:
        self.watchlist.clear()
        self.model.sync_structure()

    def save_to_path(self, path: str) -> None:
        target_name = self._session.process_name if self._session else ""
        self.watchlist.save_json(path, target_process=target_name)
        self.statusMessage.emit(f"Saved watchlist to {path}")

    def load_from_path(self, path: str) -> None:
        target_name, loaded = self.watchlist.load_json(path, replace=True)
        self.watchlist.refresh_all(self._session)
        self.model.sync_structure()
        self.statusMessage.emit(f"Loaded {len(loaded)} entries from {path} ({target_name})")

    def _save_json_dialog(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Address Table", "betche_table.json", "JSON Files (*.json);;All Files (*)"
        )
        if path:
            try:
                self.save_to_path(path)
            except Exception as exc:
                QMessageBox.warning(self, "Save Failed", str(exc))

    def _load_json_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Load Address Table", "", "JSON Files (*.json);;All Files (*)"
        )
        if path:
            try:
                self.load_from_path(path)
            except Exception as exc:
                QMessageBox.warning(self, "Load Failed", str(exc))

    def _open_add_dialog(self) -> None:
        dlg = AddAddressDialog(self._session, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            try:
                label, vtype, addr, chain = dlg.build_spec()
                if chain is not None:
                    self.add_pointer_entry(chain, vtype, label=label)
                elif addr is not None:
                    self.watchlist.add_address(addr, vtype, label=label)
                    self.watchlist.refresh_all(self._session)
                    self.model.sync_structure()
            except Exception as exc:
                QMessageBox.warning(self, "Invalid Address", str(exc))

    def _pointer_scan_selected(self) -> None:
        entries = self._selected_entries()
        if not entries:
            return
        target = entries[0].last_resolved_address or entries[0].address
        if target:
            self.pointerScanRequested.emit(target)

    def _show_context_menu(self, pos: Any) -> None:
        entries = self._selected_entries()
        if not entries:
            return
        first = entries[0]
        menu = QMenu(self)

        act_freeze = QAction("Toggle Freeze", self)
        act_freeze.triggered.connect(
            lambda: self._toggle_freeze_selected(entries)
        )
        menu.addAction(act_freeze)

        target_addr = first.last_resolved_address or first.address
        if target_addr:
            act_ptr = QAction("Find Pointers to Resolved Address", self)
            act_ptr.triggered.connect(lambda: self.pointerScanRequested.emit(target_addr))
            menu.addAction(act_ptr)

            act_dis = QAction("Disassemble at Resolved Address", self)
            act_dis.triggered.connect(lambda: self.disassembleRequested.emit(target_addr))
            menu.addAction(act_dis)

            act_copy = QAction(f"Copy 0x{target_addr:X}", self)
            act_copy.triggered.connect(
                lambda: QApplication.clipboard().setText(f"0x{target_addr:X}")
            )
            menu.addAction(act_copy)

        menu.addSeparator()
        act_del = QAction("Remove Selected", self)
        act_del.triggered.connect(self.remove_selected)
        menu.addAction(act_del)

        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _toggle_freeze_selected(self, entries: list[WatchEntry]) -> None:
        for e in entries:
            self.watchlist.set_frozen(e.entry_id, not e.frozen, session=self._session)
        self.model.refresh_values()
