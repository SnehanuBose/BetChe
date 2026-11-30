"""Process picker dialog with live search/filtering."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from betche_core import ProcessInfo, enumerate_processes
from betche_ui.theme import get_mono_font


class ProcessPickerDialog(QDialog):
    """Modal process list dialog with live search by name, PID, or path."""

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Attach to Process")
        self.resize(760, 480)
        self._processes: list[ProcessInfo] = []
        self._filtered: list[ProcessInfo] = []
        self.selected_process: ProcessInfo | None = None

        layout = QVBoxLayout(self)

        top_bar = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter by process name, PID, or path...")
        self.search_edit.textChanged.connect(self._apply_filter)
        top_bar.addWidget(QLabel("Search:"))
        top_bar.addWidget(self.search_edit, 1)

        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh_processes)
        top_bar.addWidget(self.refresh_btn)
        layout.addLayout(top_bar)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["PID", "Name", "Arch", "Threads", "Executable Path"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.itemDoubleClicked.connect(lambda _item: self._accept_selected())
        self.table.itemSelectionChanged.connect(self._update_attach_enabled)
        layout.addWidget(self.table, 1)

        bottom_bar = QHBoxLayout()
        self.read_only_cb = QCheckBox("Attach Read-Only")
        bottom_bar.addWidget(self.read_only_cb)

        self.count_label = QLabel("0 processes")
        bottom_bar.addWidget(self.count_label)
        bottom_bar.addStretch(1)

        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.reject)
        self.attach_btn = QPushButton("Attach")
        self.attach_btn.setObjectName("PrimaryBtn")
        self.attach_btn.setEnabled(False)
        self.attach_btn.clicked.connect(self._accept_selected)

        bottom_bar.addWidget(self.cancel_btn)
        bottom_bar.addWidget(self.attach_btn)
        layout.addLayout(bottom_bar)

        self.refresh_processes()
        self.search_edit.setFocus()

    def refresh_processes(self) -> None:
        self._processes = enumerate_processes(enrich=True)
        self._apply_filter()

    def _apply_filter(self) -> None:
        needle = self.search_edit.text().strip().lower()
        if not needle:
            self._filtered = list(self._processes)
        else:
            self._filtered = [
                p
                for p in self._processes
                if needle in p.name.lower()
                or needle in str(p.pid)
                or needle in p.exe_path.lower()
            ]
        self._populate_table()

    def _populate_table(self) -> None:
        mono = get_mono_font(9)
        self.table.setRowCount(len(self._filtered))
        for row, proc in enumerate(self._filtered):
            pid_item = QTableWidgetItem(str(proc.pid))
            pid_item.setFont(mono)
            pid_item.setData(Qt.ItemDataRole.UserRole, proc)
            name_item = QTableWidgetItem(proc.name)
            arch_item = QTableWidgetItem(proc.arch_label)
            arch_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            thr_item = QTableWidgetItem(str(proc.thread_count))
            thr_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            path_item = QTableWidgetItem(proc.exe_path)

            self.table.setItem(row, 0, pid_item)
            self.table.setItem(row, 1, name_item)
            self.table.setItem(row, 2, arch_item)
            self.table.setItem(row, 3, thr_item)
            self.table.setItem(row, 4, path_item)

        self.count_label.setText(f"{len(self._filtered)} processes")
        if self._filtered:
            self.table.selectRow(0)
        self._update_attach_enabled()

    def _update_attach_enabled(self) -> None:
        self.attach_btn.setEnabled(bool(self.table.selectedItems()))

    def _accept_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._filtered):
            return
        self.selected_process = self._filtered[row]
        self.accept()
