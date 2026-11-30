"""Multi-level pointer scanner panel with background worker."""

from __future__ import annotations

import threading
import time
from typing import Any

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from betche_core import (
    PointerChain,
    PointerScanner,
    ProcessSession,
    ValueType,
    rescan_pointer_chains,
    resolve_pointer_chain,
)
from betche_ui.theme import get_mono_font


class _PointerWorker(QThread):
    # Use object for byte counts so >2 GiB processes never overflow 32-bit C++ int.
    progressChanged = Signal(object, object)
    scanFinished = Signal(list, float, str, bool)  # list[PointerChain], elapsed, error, cancelled

    def __init__(
        self,
        session: ProcessSession,
        target_address: int,
        *,
        max_depth: int,
        max_offset: int,
        alignment: int | None,
        only_static_roots: bool,
        custom_roots: list[int] | None,
        cancel_event: threading.Event,
    ) -> None:
        super().__init__()
        self.session = session
        self.target_address = target_address
        self.max_depth = max_depth
        self.max_offset = max_offset
        self.alignment = alignment
        self.only_static_roots = only_static_roots
        self.custom_roots = custom_roots
        self.cancel_event = cancel_event
        self._last_pct = -1
        self._last_emit = 0.0

    def _on_progress(self, done: int, total: int) -> None:
        pct = 100 if total <= 0 else max(0, min(100, int((done * 100) / total)))
        now = time.monotonic()
        if pct != self._last_pct or (now - self._last_emit) >= 0.05 or done >= total:
            self._last_pct = pct
            self._last_emit = now
            self.progressChanged.emit(int(done), int(total))

    def run(self) -> None:
        t0 = time.perf_counter()
        try:
            scanner = PointerScanner(self.session)
            chains = scanner.scan(
                self.target_address,
                max_depth=self.max_depth,
                max_offset=self.max_offset,
                alignment=self.alignment,
                only_static_roots=self.only_static_roots,
                custom_roots=self.custom_roots,
                max_results=500,
                cancel_event=self.cancel_event,
                on_progress=self._on_progress,
            )
            cancelled = bool(self.cancel_event and self.cancel_event.is_set())
            self.scanFinished.emit(chains, time.perf_counter() - t0, "", cancelled)
        except Exception as exc:
            self.scanFinished.emit([], time.perf_counter() - t0, str(exc), False)


class PointerPanel(QWidget):
    """Pointer discovery UI that outputs PointerChain results to add to Watchlist."""

    addPointerRequested = Signal(object, object, str)  # PointerChain, ValueType, label
    statusMessage = Signal(str)

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._session: ProcessSession | None = None
        self._worker: _PointerWorker | None = None
        self._cancel_event = threading.Event()
        self._chains: list[PointerChain] = []
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Target Address:"))
        self.target_edit = QLineEdit()
        self.target_edit.setPlaceholderText("0x7FF600123456 or module+0x1234")
        controls.addWidget(self.target_edit, 2)

        controls.addWidget(QLabel("Max Depth:"))
        self.depth_spin = QSpinBox()
        self.depth_spin.setRange(1, 6)
        self.depth_spin.setValue(3)
        controls.addWidget(self.depth_spin)

        controls.addWidget(QLabel("Max Offset:"))
        self.offset_edit = QLineEdit("0x1000")
        self.offset_edit.setMaximumWidth(90)
        controls.addWidget(self.offset_edit)

        controls.addWidget(QLabel("Align:"))
        self.align_combo = QComboBox()
        self.align_combo.addItem("Ptr Size", None)
        self.align_combo.addItem("4-byte", 4)
        self.align_combo.addItem("8-byte", 8)
        controls.addWidget(self.align_combo)

        self.scan_btn = QPushButton("Scan Pointers")
        self.scan_btn.setObjectName("PrimaryBtn")
        self.scan_btn.clicked.connect(self.run_scan)
        controls.addWidget(self.scan_btn)

        self.rescan_btn = QPushButton("Rescan")
        self.rescan_btn.setObjectName("AccentBtn")
        self.rescan_btn.setEnabled(False)
        self.rescan_btn.clicked.connect(self.run_rescan)
        controls.addWidget(self.rescan_btn)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setObjectName("DangerBtn")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self.cancel_scan)
        controls.addWidget(self.cancel_btn)
        layout.addLayout(controls)

        opts_row = QHBoxLayout()
        self.static_only_cb = QCheckBox("Static Module Roots Only")
        self.static_only_cb.setChecked(True)
        opts_row.addWidget(self.static_only_cb)

        opts_row.addWidget(QLabel("Custom Root (optional):"))
        self.custom_root_edit = QLineEdit()
        self.custom_root_edit.setPlaceholderText("Optional hex root address (e.g. from test/VM)")
        opts_row.addWidget(self.custom_root_edit, 1)

        self.add_btn = QPushButton("+ Add Selected Chain to Watchlist")
        self.add_btn.clicked.connect(self._add_selected)
        opts_row.addWidget(self.add_btn)
        layout.addLayout(opts_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        layout.addWidget(self.progress)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Root", "Offsets", "Resolved Address", "Current Int32"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.itemDoubleClicked.connect(lambda _item: self._add_selected())
        layout.addWidget(self.table, 1)

        self.info_label = QLabel("Enter a target address to scan for pointer paths.")
        self.info_label.setStyleSheet("color: #94a3b8;")
        layout.addWidget(self.info_label)

    def set_session(self, session: ProcessSession | None) -> None:
        self.cancel_scan()
        self._session = session
        self._chains = []
        self.table.setRowCount(0)
        self.scan_btn.setEnabled(session is not None and session.is_open)
        self.rescan_btn.setEnabled(False)

    def set_target_address(self, address: int) -> None:
        self.target_edit.setText(f"0x{address:X}")

    def run_scan(self) -> None:
        if self._session is None or not self._session.is_open:
            return
        if self._worker is not None and self._worker.isRunning():
            return

        try:
            target_addr = self._session.resolve_symbol(self.target_edit.text().strip())
            max_offset = int(self.offset_edit.text().strip() or "0x1000", 0)
            custom_raw = self.custom_root_edit.text().strip()
            custom_roots = [int(custom_raw, 0)] if custom_raw else None
        except Exception as exc:
            self.info_label.setText(f"Invalid input: {exc}")
            return

        self._cancel_event.clear()
        self.progress.setValue(0)
        self.scan_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.info_label.setText("Building pointer map and resolving chains...")

        self._worker = _PointerWorker(
            self._session,
            target_addr,
            max_depth=self.depth_spin.value(),
            max_offset=max_offset,
            alignment=self.align_combo.currentData(),
            only_static_roots=self.static_only_cb.isChecked(),
            custom_roots=custom_roots,
            cancel_event=self._cancel_event,
        )
        self._worker.progressChanged.connect(self._on_progress)
        self._worker.scanFinished.connect(self._on_finished)
        self._worker.start()

    def _on_progress(self, done: object, total: object) -> None:
        done_i = int(done)
        total_i = int(total)
        if total_i <= 0:
            self.progress.setValue(100)
            return
        pct = max(0, min(100, int((done_i * 100) / total_i)))
        self.progress.setValue(pct)

    def _on_finished(
        self,
        chains: list[PointerChain],
        elapsed: float,
        error: str,
        cancelled: bool,
    ) -> None:
        self.progress.setValue(0 if cancelled else 100)
        self.scan_btn.setEnabled(self._session is not None and self._session.is_open)
        self.cancel_btn.setEnabled(False)

        if error:
            self.info_label.setText(f"Pointer scan error: {error}")
            return

        if cancelled:
            self.info_label.setText(f"Pointer scan cancelled after {elapsed:.2f}s.")
            self.statusMessage.emit("Pointer scan cancelled")
            return

        self._chains = chains
        self._populate_chains(chains)
        self.rescan_btn.setEnabled(bool(chains) and self._session is not None and self._session.is_open)
        self.info_label.setText(f"Found {len(chains)} pointer chain(s) in {elapsed:.3f}s.")
        self.statusMessage.emit(f"Pointer scan found {len(chains)} chains")

    def run_rescan(self) -> None:
        if self._session is None or not self._session.is_open or not self._chains:
            return
        try:
            target_addr = self._session.resolve_symbol(self.target_edit.text().strip())
        except Exception as exc:
            self.info_label.setText(f"Invalid target address: {exc}")
            return
        surviving = rescan_pointer_chains(self._session, self._chains, target_addr)
        self._chains = surviving
        self._populate_chains(surviving)
        self.rescan_btn.setEnabled(bool(surviving))
        self.info_label.setText(f"Rescan narrowed to {len(surviving)} surviving pointer chain(s).")
        self.statusMessage.emit(f"Pointer rescan kept {len(surviving)} chains")

    def _populate_chains(self, chains: list[PointerChain]) -> None:
        mono = get_mono_font(9)
        self.table.setRowCount(len(chains))
        for row, chain in enumerate(chains):
            root_str = f'"{chain.module}"+0x{chain.base_offset:X}' if chain.module else f"0x{chain.base_address:X}"
            offs_str = " -> ".join(f"+0x{o:X}" if o >= 0 else f"-0x{-o:X}" for o in chain.offsets)
            resolved_str = "?"
            val_str = "?"
            if self._session and self._session.is_open:
                try:
                    resolved = resolve_pointer_chain(self._session, chain)
                    resolved_str = f"0x{resolved:012X}"
                    val_str = str(self._session.read_value(resolved, ValueType.INT32))
                except Exception:
                    pass

            for col, text in enumerate((root_str, offs_str, resolved_str, val_str)):
                item = QTableWidgetItem(text)
                item.setFont(mono)
                self.table.setItem(row, col, item)

    def _add_selected(self) -> None:
        row = self.table.currentRow()
        if 0 <= row < len(self._chains):
            chain = self._chains[row]
            self.addPointerRequested.emit(chain, ValueType.INT32, f"Ptr_{row + 1}")

    def cancel_scan(self) -> None:
        self._cancel_event.set()
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(5000)
