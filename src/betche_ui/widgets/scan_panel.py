"""Memory scanner panel and results table with asynchronous scan worker."""

from __future__ import annotations

import threading
import time
from typing import Any

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from betche_core import (
    ProcessSession,
    ScanMode,
    ScanOptions,
    ScanResultItem,
    ScanSession,
    ValueType,
    parse_value_input,
)
from betche_ui.models import ScanResultsModel


def _format_byte_size(num_bytes: int) -> str:
    if num_bytes >= (1 << 30):
        return f"{num_bytes / (1 << 30):.2f} GiB"
    if num_bytes >= (1 << 20):
        return f"{num_bytes / (1 << 20):.1f} MiB"
    if num_bytes >= (1 << 10):
        return f"{num_bytes / (1 << 10):.0f} KiB"
    return f"{num_bytes} B"


class _ScanWorker(QThread):
    # Use object for integer payloads so >2 GiB sizes and 64-bit counts never overflow C++ int.
    progressChanged = Signal(object, object)
    scanFinished = Signal(bool, object, float, str, bool)  # is_first, hit_count, elapsed_s, error, cancelled

    def __init__(
        self,
        scan_session: ScanSession,
        *,
        is_first: bool,
        value: Any,
        max_value: Any,
        mode: ScanMode,
        cancel_event: threading.Event,
    ) -> None:
        super().__init__()
        self.scan_session = scan_session
        self.is_first = is_first
        self.value = value
        self.max_value = max_value
        self.mode = mode
        self.cancel_event = cancel_event
        self._last_pct = -1
        self._last_emit = 0.0

    def run(self) -> None:
        t0 = time.perf_counter()
        try:
            if self.is_first:
                count = self.scan_session.first_scan(
                    self.value,
                    mode=self.mode,
                    max_value=self.max_value,
                    cancel_event=self.cancel_event,
                    on_progress=self._on_progress,
                )
            else:
                count = self.scan_session.next_scan(
                    self.value,
                    mode=self.mode,
                    max_value=self.max_value,
                    cancel_event=self.cancel_event,
                    on_progress=self._on_progress,
                )
            elapsed = time.perf_counter() - t0
            cancelled = bool(self.cancel_event and self.cancel_event.is_set())
            self.scanFinished.emit(self.is_first, int(count), elapsed, "", cancelled)
        except Exception as exc:
            elapsed = time.perf_counter() - t0
            self.scanFinished.emit(self.is_first, 0, elapsed, str(exc), False)

    def _on_progress(self, done: int, total: int) -> None:
        pct = 100 if total <= 0 else max(0, min(100, int((done * 100) / total)))
        now = time.monotonic()
        if pct != self._last_pct or (now - self._last_emit) >= 0.05 or done >= total:
            self._last_pct = pct
            self._last_emit = now
            self.progressChanged.emit(int(done), int(total))


_VALUE_TYPES: list[tuple[str, ValueType]] = [
    ("Int32 (4B)", ValueType.INT32),
    ("Int64 (8B)", ValueType.INT64),
    ("Int16 (2B)", ValueType.INT16),
    ("Int8 (1B)", ValueType.INT8),
    ("UInt32 (4B)", ValueType.UINT32),
    ("UInt64 (8B)", ValueType.UINT64),
    ("UInt16 (2B)", ValueType.UINT16),
    ("UInt8 (1B)", ValueType.UINT8),
    ("Float32 (4B)", ValueType.FLOAT32),
    ("Float64 (8B)", ValueType.FLOAT64),
    ("Bytes / AoB", ValueType.BYTES),
    ("String (UTF-8)", ValueType.UTF8),
    ("String (UTF-16)", ValueType.UTF16),
]

_SCAN_MODES: list[tuple[str, ScanMode]] = [
    ("Exact Value", ScanMode.EXACT),
    ("Unknown Initial", ScanMode.UNKNOWN),
    ("Increased Value", ScanMode.INCREASED),
    ("Decreased Value", ScanMode.DECREASED),
    ("Changed Value", ScanMode.CHANGED),
    ("Unchanged Value", ScanMode.UNCHANGED),
    ("Range (Min..Max)", ScanMode.RANGE),
]


class ScanPanel(QWidget):
    """Memory scan controls and live virtualized scan results view."""

    addWatchRequested = Signal(object)  # ScanResultItem
    pointerScanRequested = Signal(object)  # 64-bit address int
    disassembleRequested = Signal(object)  # 64-bit address int
    hexDumpRequested = Signal(object)  # 64-bit address int
    scanCompleted = Signal(object)  # arbitrary int hit_count
    statusMessage = Signal(str)

    MAX_DISPLAY_ROWS = 5000

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._session: ProcessSession | None = None
        self.scan_session: ScanSession | None = None
        self._worker: _ScanWorker | None = None
        self._cancel_event = threading.Event()

        self.results_model = ScanResultsModel(self)
        self._build_ui()

        self._live_timer = QTimer(self)
        self._live_timer.setInterval(450)
        self._live_timer.timeout.connect(self._refresh_visible_results)
        self._live_timer.start()

        self._update_controls_state()

    def _build_ui(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        root.addWidget(splitter)

        # Left side: Scan Results Table
        left_box = QWidget()
        left_layout = QVBoxLayout(left_box)
        left_layout.setContentsMargins(0, 0, 4, 0)

        header_row = QHBoxLayout()
        self.found_label = QLabel("Found: 0")
        self.found_label.setStyleSheet("font-weight: 600; color: #38bdf8;")
        header_row.addWidget(self.found_label)
        header_row.addStretch(1)
        self.add_selected_btn = QPushButton("+ Add Selected to Watchlist")
        self.add_selected_btn.clicked.connect(self._add_selected_to_watchlist)
        header_row.addWidget(self.add_selected_btn)
        left_layout.addLayout(header_row)

        self.results_table = QTableView()
        self.results_table.setModel(self.results_model)
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.results_table.doubleClicked.connect(self._on_row_double_clicked)
        self.results_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.results_table.customContextMenuRequested.connect(self._show_context_menu)
        left_layout.addWidget(self.results_table, 1)

        # Right side: Scan Configuration Panel
        right_box = QGroupBox("Memory Scanner")
        right_box.setMinimumWidth(365)
        right_box.setMaximumWidth(460)
        right_layout = QVBoxLayout(right_box)

        btn_row = QHBoxLayout()
        self.first_scan_btn = QPushButton("First Scan")
        self.first_scan_btn.setObjectName("PrimaryBtn")
        self.first_scan_btn.clicked.connect(self.run_first_scan)

        self.next_scan_btn = QPushButton("Next Scan")
        self.next_scan_btn.setObjectName("AccentBtn")
        self.next_scan_btn.clicked.connect(self.run_next_scan)

        self.reset_btn = QPushButton("Reset")
        self.reset_btn.clicked.connect(self.reset_scan)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setObjectName("DangerBtn")
        self.cancel_btn.clicked.connect(self.cancel_scan)

        btn_row.addWidget(self.first_scan_btn)
        btn_row.addWidget(self.next_scan_btn)
        btn_row.addWidget(self.reset_btn)
        btn_row.addWidget(self.cancel_btn)
        right_layout.addLayout(btn_row)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)

        val_row = QHBoxLayout()
        self.value_edit = QLineEdit()
        self.value_edit.setPlaceholderText("e.g. 100 or 48 8B ?? 90")
        self.value_edit.returnPressed.connect(self._on_enter_pressed)
        self.hex_cb = QCheckBox("Hex")
        self.hex_cb.toggled.connect(self.results_model.set_display_hex)
        val_row.addWidget(self.value_edit, 1)
        val_row.addWidget(self.hex_cb)
        form.addRow("Value:", val_row)

        self.max_value_edit = QLineEdit()
        self.max_value_edit.setPlaceholderText("Upper bound (for Range mode)")
        form.addRow("Max Value:", self.max_value_edit)

        self.type_combo = QComboBox()
        for label, vt in _VALUE_TYPES:
            self.type_combo.addItem(label, vt)
        self.type_combo.currentIndexChanged.connect(self._update_controls_state)
        form.addRow("Value Type:", self.type_combo)

        self.mode_combo = QComboBox()
        for label, mode in _SCAN_MODES:
            self.mode_combo.addItem(label, mode)
        self.mode_combo.currentIndexChanged.connect(self._update_controls_state)
        form.addRow("Scan Mode:", self.mode_combo)

        self.align_combo = QComboBox()
        self.align_combo.addItem("Auto (Type Size)", None)
        self.align_combo.addItem("1-byte (Unaligned)", 1)
        self.align_combo.addItem("4-byte Aligned", 4)
        self.align_combo.addItem("8-byte Aligned", 8)
        form.addRow("Alignment:", self.align_combo)

        right_layout.addLayout(form)

        flags_row1 = QHBoxLayout()
        self.writable_cb = QCheckBox("Writable Only")
        self.writable_cb.setChecked(True)
        self.exec_cb = QCheckBox("Executable Only")
        self.case_cb = QCheckBox("Case Sensitive")
        self.case_cb.setChecked(True)
        flags_row1.addWidget(self.writable_cb)
        flags_row1.addWidget(self.exec_cb)
        flags_row1.addWidget(self.case_cb)
        right_layout.addLayout(flags_row1)

        flags_row2 = QHBoxLayout()
        self.start_addr_edit = QLineEdit("0x0")
        self.end_addr_edit = QLineEdit("0x7FFFFFFFFFFF")
        flags_row2.addWidget(QLabel("Range:"))
        flags_row2.addWidget(self.start_addr_edit)
        flags_row2.addWidget(QLabel("-"))
        flags_row2.addWidget(self.end_addr_edit)
        right_layout.addLayout(flags_row2)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        right_layout.addWidget(self.progress_bar)

        self.scan_info_label = QLabel("Attach to a process to begin scanning.")
        self.scan_info_label.setWordWrap(True)
        self.scan_info_label.setStyleSheet("color: #94a3b8;")
        right_layout.addWidget(self.scan_info_label)
        right_layout.addStretch(1)

        splitter.addWidget(left_box)
        splitter.addWidget(right_box)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

    def set_session(self, session: ProcessSession | None) -> None:
        self.cancel_scan()
        self._session = session
        self.scan_session = None
        self.results_model.set_results([])
        self.found_label.setText("Found: 0")
        self.progress_bar.setValue(0)
        if session and session.is_open:
            self.scan_info_label.setText(
                f"Attached to {session.process_name} (PID {session.pid}, {'x64' if session.is_64bit else 'x86'})."
            )
        else:
            self.scan_info_label.setText("Attach to a process to begin scanning.")
        self._update_controls_state()

    def _current_value_type(self) -> ValueType:
        return self.type_combo.currentData()

    def _current_scan_mode(self) -> ScanMode:
        return self.mode_combo.currentData()

    def _build_scan_options(self) -> ScanOptions:
        start_txt = self.start_addr_edit.text().strip() or "0x0"
        end_txt = self.end_addr_edit.text().strip() or "0x7FFFFFFFFFFF"
        start_addr = int(start_txt, 0)
        end_addr = int(end_txt, 0)
        return ScanOptions(
            alignment=self.align_combo.currentData(),
            writable_only=self.writable_cb.isChecked(),
            executable_only=self.exec_cb.isChecked(),
            case_sensitive=self.case_cb.isChecked(),
            start_address=start_addr,
            end_address=end_addr,
        )

    def _update_controls_state(self) -> None:
        has_sess = self._session is not None and self._session.is_open
        scanning = self._worker is not None and self._worker.isRunning()
        has_scanned = self.scan_session is not None and self.scan_session.has_scanned
        mode = self._current_scan_mode()
        vtype = self._current_value_type()

        needs_val = mode in (ScanMode.EXACT, ScanMode.RANGE)
        needs_max = mode == ScanMode.RANGE

        self.value_edit.setEnabled(has_sess and not scanning and needs_val)
        self.max_value_edit.setEnabled(has_sess and not scanning and needs_max)
        self.type_combo.setEnabled(not scanning and not has_scanned)
        self.align_combo.setEnabled(not scanning and not has_scanned)
        self.writable_cb.setEnabled(not scanning and not has_scanned)
        self.exec_cb.setEnabled(not scanning and not has_scanned)
        self.case_cb.setEnabled(not scanning and vtype in (ValueType.UTF8, ValueType.UTF16))

        can_first = has_sess and not scanning and mode in (ScanMode.EXACT, ScanMode.RANGE, ScanMode.UNKNOWN)
        can_next = has_sess and not scanning and has_scanned and mode != ScanMode.UNKNOWN

        self.first_scan_btn.setEnabled(can_first)
        self.next_scan_btn.setEnabled(can_next)
        self.reset_btn.setEnabled(has_sess and not scanning and has_scanned)
        self.cancel_btn.setEnabled(scanning)

        # Convenient default for AoB scans: uncheck writable-only if user wants executable code patterns?
        # Keep explicit user toggle, only disable hex for string types.
        self.hex_cb.setEnabled(vtype not in (ValueType.BYTES, ValueType.UTF8, ValueType.UTF16))

    def _on_enter_pressed(self) -> None:
        if self.scan_session is not None and self.scan_session.has_scanned and self.next_scan_btn.isEnabled():
            self.run_next_scan()
        elif self.first_scan_btn.isEnabled():
            self.run_first_scan()

    def _parse_inputs(self, mode: ScanMode, vtype: ValueType) -> tuple[Any, Any]:
        is_hex = self.hex_cb.isChecked()
        if mode in (ScanMode.UNKNOWN, ScanMode.INCREASED, ScanMode.DECREASED, ScanMode.CHANGED, ScanMode.UNCHANGED):
            return None, None
        raw_val = self.value_edit.text().strip()
        parsed_val = parse_value_input(raw_val, vtype, is_hex=is_hex)
        parsed_max = None
        if mode == ScanMode.RANGE:
            raw_max = self.max_value_edit.text().strip()
            parsed_max = parse_value_input(raw_max, vtype, is_hex=is_hex)
        return parsed_val, parsed_max

    def run_first_scan(self) -> None:
        if self._session is None or not self._session.is_open:
            return
        if not self._session.is_alive():
            self.scan_info_label.setText("Target process is no longer running.")
            self.statusMessage.emit("Target process exited")
            return
        if self._worker is not None and self._worker.isRunning():
            return

        vtype = self._current_value_type()
        mode = self._current_scan_mode()
        try:
            val, max_val = self._parse_inputs(mode, vtype)
            opts = self._build_scan_options()
        except Exception as exc:
            self.scan_info_label.setText(f"Input error: {exc}")
            self.statusMessage.emit(f"Invalid scan input: {exc}")
            return

        self.scan_session = ScanSession(self._session, vtype, options=opts)
        self._start_worker(is_first=True, value=val, max_value=max_val, mode=mode)

    def run_next_scan(self) -> None:
        if self._session is None or not self._session.is_open or self.scan_session is None:
            return
        if not self._session.is_alive():
            self.scan_info_label.setText("Target process is no longer running.")
            self.statusMessage.emit("Target process exited")
            return
        if self._worker is not None and self._worker.isRunning():
            return

        mode = self._current_scan_mode()
        try:
            val, max_val = self._parse_inputs(mode, self.scan_session.value_type)
        except Exception as exc:
            self.scan_info_label.setText(f"Input error: {exc}")
            self.statusMessage.emit(f"Invalid scan input: {exc}")
            return

        self._start_worker(is_first=False, value=val, max_value=max_val, mode=mode)

    def _start_worker(self, *, is_first: bool, value: Any, max_value: Any, mode: ScanMode) -> None:
        assert self.scan_session is not None
        self._cancel_event.clear()
        self.progress_bar.setValue(0)
        self.scan_info_label.setText("Scanning memory...")
        self._worker = _ScanWorker(
            self.scan_session,
            is_first=is_first,
            value=value,
            max_value=max_value,
            mode=mode,
            cancel_event=self._cancel_event,
        )
        self._worker.progressChanged.connect(self._on_progress)
        self._worker.scanFinished.connect(self._on_scan_finished)
        self._update_controls_state()
        self._worker.start()

    def _on_progress(self, done: object, total: object) -> None:
        done_i = int(done)
        total_i = int(total)
        if total_i <= 0:
            self.progress_bar.setValue(100)
            return
        pct = max(0, min(100, int((done_i * 100) / total_i)))
        self.progress_bar.setValue(pct)
        self.scan_info_label.setText(
            f"Scanning memory... {_format_byte_size(done_i)} / {_format_byte_size(total_i)} ({pct}%)"
        )

    def _on_scan_finished(
        self,
        is_first: bool,
        hit_count: object,
        elapsed_s: float,
        error: str,
        cancelled: bool,
    ) -> None:
        count = int(hit_count)
        self.progress_bar.setValue(0 if cancelled else 100)
        self._update_controls_state()
        if error:
            self.scan_info_label.setText(f"Scan error: {error}")
            self.statusMessage.emit(f"Scan failed: {error}")
            return

        if cancelled:
            self.scan_info_label.setText(f"Scan cancelled after {elapsed_s:.2f}s.")
            self.statusMessage.emit("Scan cancelled")
            return

        if self.scan_session is None:
            return

        if self.scan_session.is_unknown_snapshot:
            self.results_model.set_results([])
            self.found_label.setText(f"Snapshot: ~{count:,} candidate slots")
            self.scan_info_label.setText(
                f"Snapshot captured in {elapsed_s:.2f}s. Trigger a change and pick Increased / Decreased / Changed."
            )
            if self._current_scan_mode() == ScanMode.UNKNOWN:
                # Auto-switch mode dropdown to Changed Value for fluid next-scan UX
                for idx in range(self.mode_combo.count()):
                    if self.mode_combo.itemData(idx) == ScanMode.CHANGED:
                        self.mode_combo.setCurrentIndex(idx)
                        break
        else:
            items = self.scan_session.get_results(limit=self.MAX_DISPLAY_ROWS, refresh_live=False)
            self.results_model.set_results(items)
            if count > self.MAX_DISPLAY_ROWS:
                self.found_label.setText(
                    f"Found: {count:,} (showing first {self.MAX_DISPLAY_ROWS:,})"
                )
            else:
                self.found_label.setText(f"Found: {count:,}")
            phase = "First scan" if is_first else "Next scan"
            self.scan_info_label.setText(f"{phase} complete: {count:,} match(es) in {elapsed_s:.3f}s.")

        self.scanCompleted.emit(count)
        self.statusMessage.emit(f"Scan completed ({count:,} results in {elapsed_s:.3f}s)")

    def reset_scan(self) -> None:
        self.cancel_scan()
        self.scan_session = None
        self.results_model.set_results([])
        self.found_label.setText("Found: 0")
        self.progress_bar.setValue(0)
        self.scan_info_label.setText("Scan reset.")
        self._update_controls_state()

    def cancel_scan(self) -> None:
        self._cancel_event.set()
        if self._worker is not None and self._worker.isRunning():
            self._worker.wait(5000)

    def _refresh_visible_results(self) -> None:
        if self._session is None or not self._session.is_open or not self._session.is_alive():
            return
        if self._worker is not None and self._worker.isRunning():
            return
        if self.scan_session is None or not self.scan_session.has_scanned:
            return
        if self.scan_session.is_unknown_snapshot:
            return
        if 0 < self.scan_session.result_count <= 500:
            items = self.scan_session.get_results(limit=500, refresh_live=True)
            self.results_model.set_results(items)

    def _selected_items(self) -> list[ScanResultItem]:
        rows = sorted({idx.row() for idx in self.results_table.selectionModel().selectedRows()})
        items: list[ScanResultItem] = []
        for r in rows:
            it = self.results_model.item_at(r)
            if it is not None:
                items.append(it)
        return items

    def _on_row_double_clicked(self, index: Any) -> None:
        item = self.results_model.item_at(index.row())
        if item is not None:
            self.addWatchRequested.emit(item)

    def _add_selected_to_watchlist(self) -> None:
        for item in self._selected_items():
            self.addWatchRequested.emit(item)

    def _show_context_menu(self, pos: Any) -> None:
        items = self._selected_items()
        if not items:
            return
        first = items[0]
        menu = QMenu(self)

        act_watch = QAction("Add Selected to Watchlist", self)
        act_watch.triggered.connect(self._add_selected_to_watchlist)
        menu.addAction(act_watch)

        act_ptr = QAction("Find Pointers to Address", self)
        act_ptr.triggered.connect(lambda: self.pointerScanRequested.emit(first.address))
        menu.addAction(act_ptr)

        act_disasm = QAction("Disassemble Around Address", self)
        act_disasm.triggered.connect(lambda: self.disassembleRequested.emit(first.address))
        menu.addAction(act_disasm)

        act_hex = QAction("Browse Memory (Hex Dump)", self)
        act_hex.triggered.connect(lambda: self.hexDumpRequested.emit(first.address))
        menu.addAction(act_hex)

        menu.addSeparator()
        act_copy = QAction(f"Copy 0x{first.address:X}", self)
        act_copy.triggered.connect(
            lambda: QApplication.clipboard().setText(f"0x{first.address:X}")
        )
        menu.addAction(act_copy)

        menu.exec(self.results_table.viewport().mapToGlobal(pos))
