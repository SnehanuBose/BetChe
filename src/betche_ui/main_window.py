"""Main dark-mode desktop window integrating BetChe Core and UI panels."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QCloseEvent, QKeySequence
from PySide6.QtWidgets import (
    QDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QToolBar,
    QWidget,
)

from betche_core import (
    FreezeManager,
    ProcessSession,
    ScriptingEngine,
    Watchlist,
)
from betche_ui.widgets import (
    InspectorPanel,
    PointerPanel,
    ProcessPickerDialog,
    ScanPanel,
    ScriptConsolePanel,
    WatchlistPanel,
)


class MainWindow(QMainWindow):
    """Primary BetChe desktop window."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("BetChe — Memory Inspection & Debugging Suite")
        self.resize(1340, 860)

        self.session: ProcessSession | None = None
        self.watchlist = Watchlist()
        self.freeze_manager = FreezeManager(self.watchlist, interval_s=0.05)
        self.scripting_engine = ScriptingEngine(
            watchlist=self.watchlist,
            freeze_manager=self.freeze_manager,
        )

        self._build_toolbar()
        self._build_central_workspace()
        self._set_status("Ready. Attach to a process to begin.")

    def _build_toolbar(self) -> None:
        toolbar = QToolBar("Main Toolbar")
        toolbar.setMovable(False)
        self.addToolBar(toolbar)

        self.attach_btn = QPushButton("Attach Process...")
        self.attach_btn.setObjectName("PrimaryBtn")
        self.attach_btn.clicked.connect(self.open_process_picker)
        toolbar.addWidget(self.attach_btn)

        self.detach_btn = QPushButton("Detach")
        self.detach_btn.setEnabled(False)
        self.detach_btn.clicked.connect(self.detach_process)
        toolbar.addWidget(self.detach_btn)

        toolbar.addSeparator()

        self.process_badge = QLabel("  No process attached  ")
        self.process_badge.setStyleSheet(
            "background-color: #1e2330; color: #94a3b8; border: 1px solid #334155; "
            "border-radius: 4px; padding: 4px 10px; font-weight: 600;"
        )
        toolbar.addWidget(self.process_badge)

        spacer = QWidget()
        spacer.setMinimumWidth(16)
        toolbar.addWidget(spacer)

        act_attach = QAction("Attach", self)
        act_attach.setShortcut(QKeySequence("Ctrl+O"))
        act_attach.triggered.connect(self.open_process_picker)
        self.addAction(act_attach)

        self.setStatusBar(QStatusBar(self))

    def _build_central_workspace(self) -> None:
        splitter = QSplitter(Qt.Orientation.Vertical)
        self.setCentralWidget(splitter)

        self.workspace_tabs = QTabWidget()

        self.scan_panel = ScanPanel()
        self.pointer_panel = PointerPanel()
        self.inspector_panel = InspectorPanel()
        self.script_panel = ScriptConsolePanel(self.scripting_engine)
        self.watchlist_panel = WatchlistPanel(self.watchlist, self.freeze_manager)

        self.workspace_tabs.addTab(self.scan_panel, "Memory Scanner")
        self.workspace_tabs.addTab(self.pointer_panel, "Pointer Scanner")
        self.workspace_tabs.addTab(self.inspector_panel, "Disassembler && Modules")
        self.workspace_tabs.addTab(self.script_panel, "Python Console")

        splitter.addWidget(self.workspace_tabs)
        splitter.addWidget(self.watchlist_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)

        # Wire cross-panel interactions
        self.scan_panel.addWatchRequested.connect(self.watchlist_panel.add_entry_from_scan)
        self.scan_panel.pointerScanRequested.connect(self._open_pointer_scan_for)
        self.scan_panel.disassembleRequested.connect(lambda addr: self._open_inspector_at(addr, False))
        self.scan_panel.hexDumpRequested.connect(lambda addr: self._open_inspector_at(addr, True))
        self.scan_panel.scanCompleted.connect(self._sync_script_context)
        self.scan_panel.statusMessage.connect(self._set_status)

        self.pointer_panel.addPointerRequested.connect(self.watchlist_panel.add_pointer_entry)
        self.pointer_panel.statusMessage.connect(self._set_status)

        self.inspector_panel.statusMessage.connect(self._set_status)

        self.watchlist_panel.pointerScanRequested.connect(self._open_pointer_scan_for)
        self.watchlist_panel.disassembleRequested.connect(lambda addr: self._open_inspector_at(addr, False))
        self.watchlist_panel.statusMessage.connect(self._set_status)

        self.script_panel.watchlistChanged.connect(self._on_script_watchlist_changed)
        self.script_panel.statusMessage.connect(self._set_status)

    def _set_status(self, message: str) -> None:
        self.statusBar().showMessage(message, 6000)

    def _sync_script_context(self, *_args: Any) -> None:
        self.scripting_engine.bind_context(
            session=self.session,
            watchlist=self.watchlist,
            freeze_manager=self.freeze_manager,
            scanner=self.scan_panel.scan_session,
        )

    def _on_script_watchlist_changed(self) -> None:
        self.watchlist_panel.watchlist.refresh_all(self.session)
        self.watchlist_panel.model.sync_structure()

    def _open_pointer_scan_for(self, address: int) -> None:
        self.pointer_panel.set_target_address(address)
        self.workspace_tabs.setCurrentWidget(self.pointer_panel)

    def _open_inspector_at(self, address: int, show_hex: bool) -> None:
        self.workspace_tabs.setCurrentWidget(self.inspector_panel)
        self.inspector_panel.inspect_address(address, show_hex=show_hex)

    def open_process_picker(self) -> None:
        dlg = ProcessPickerDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.selected_process is not None:
            self.attach_to_pid(
                dlg.selected_process.pid,
                read_only=dlg.read_only_cb.isChecked(),
                name=dlg.selected_process.name,
            )

    def attach_to_pid(
        self,
        pid: int,
        *,
        read_only: bool = False,
        name: str = "",
    ) -> bool:
        self.detach_process()
        try:
            self.session = ProcessSession.open(pid, read_only=read_only, name=name)
        except Exception as exc:
            QMessageBox.critical(self, "Attach Failed", str(exc))
            self._set_status(f"Failed to attach to PID {pid}: {exc}")
            return False

        arch = "x64" if self.session.is_64bit else "x86"
        mode = "RW" if self.session.can_write else "RO"
        self.process_badge.setText(f"  {self.session.process_name} (PID {self.session.pid}) • {arch} • {mode}  ")
        self.process_badge.setStyleSheet(
            "background-color: #0c2b29; color: #34d399; border: 1px solid #059669; "
            "border-radius: 4px; padding: 4px 10px; font-weight: 600;"
        )
        self.detach_btn.setEnabled(True)

        self.scan_panel.set_session(self.session)
        self.pointer_panel.set_session(self.session)
        self.inspector_panel.set_session(self.session)
        self.watchlist_panel.set_session(self.session)

        self.freeze_manager.attach(self.session)
        if self.session.can_write:
            self.freeze_manager.start()
        self._sync_script_context()
        self._set_status(f"Attached to {self.session.process_name} (PID {self.session.pid})")
        return True

    def detach_process(self) -> None:
        self.scan_panel.set_session(None)
        self.pointer_panel.set_session(None)
        self.inspector_panel.set_session(None)
        self.freeze_manager.stop()
        self.freeze_manager.attach(None)

        if self.session is not None:
            self.session.close()
            self.session = None

        self.watchlist_panel.set_session(None)
        self._sync_script_context()
        self.detach_btn.setEnabled(False)
        self.process_badge.setText("  No process attached  ")
        self.process_badge.setStyleSheet(
            "background-color: #1e2330; color: #94a3b8; border: 1px solid #334155; "
            "border-radius: 4px; padding: 4px 10px; font-weight: 600;"
        )
        self._set_status("Detached from process.")

    def closeEvent(self, event: QCloseEvent) -> None:
        self.scan_panel._live_timer.stop()
        self.watchlist_panel._refresh_timer.stop()
        self.detach_process()
        super().closeEvent(event)
