"""Qt TableModels for high-volume scan results and editable live watchlists."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor

from betche_core import (
    ProcessSession,
    ScanResultItem,
    ValueType,
    WatchEntry,
    Watchlist,
    format_value,
    parse_value_type,
)
from betche_ui.theme import get_mono_font


class ScanResultsModel(QAbstractTableModel):
    """Read-only virtualized table model displaying scan results."""

    HEADERS = ("Address", "Value", "Previous", "Module / Region")

    def __init__(self, parent: Any = None) -> None:
        super().__init__(parent)
        self._items: list[ScanResultItem] = []
        self._display_hex = False
        self._mono_font = get_mono_font(9)

    def set_display_hex(self, enabled: bool) -> None:
        if self._display_hex != enabled:
            self._display_hex = enabled
            if self._items:
                top_left = self.index(0, 1)
                bottom_right = self.index(len(self._items) - 1, 2)
                self.dataChanged.emit(top_left, bottom_right)

    def set_results(self, items: list[ScanResultItem]) -> None:
        self.beginResetModel()
        self._items = items
        self.endResetModel()

    def item_at(self, row: int) -> ScanResultItem | None:
        if 0 <= row < len(self._items):
            return self._items[row]
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._items)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.HEADERS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        item = self._items[index.row()]
        col = index.column()

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return f"0x{item.address:012X}"
            if col == 1:
                return format_value(item.value, item.value_type, as_hex=self._display_hex)
            if col == 2:
                return format_value(item.previous_value, item.value_type, as_hex=self._display_hex)
            if col == 3:
                return item.region_label or "heap / private"

        if role == Qt.ItemDataRole.FontRole and col in (0, 1, 2):
            return self._mono_font

        if role == Qt.ItemDataRole.ForegroundRole:
            if col == 0:
                return QColor("#38bdf8")
            if col == 1 and item.value != item.previous_value:
                return QColor("#f87171")
            if col == 3:
                return QColor("#94a3b8")

        return None


class WatchlistModel(QAbstractTableModel):
    """Editable Qt TableModel synchronized with betche_core.Watchlist."""

    HEADERS = ("Freeze", "Label", "Address / Pointer", "Type", "Value", "Status")
    COL_FREEZE = 0
    COL_LABEL = 1
    COL_ADDRESS = 2
    COL_TYPE = 3
    COL_VALUE = 4
    COL_STATUS = 5

    statusMessage = Signal(str)

    def __init__(self, watchlist: Watchlist, parent: Any = None) -> None:
        super().__init__(parent)
        self.watchlist = watchlist
        self._session: ProcessSession | None = None
        self._entries: list[WatchEntry] = watchlist.entries()
        self._mono_font = get_mono_font(9)

    def set_session(self, session: ProcessSession | None) -> None:
        self._session = session

    def sync_structure(self) -> None:
        self.beginResetModel()
        self._entries = self.watchlist.entries()
        self.endResetModel()

    def refresh_values(self) -> None:
        current = self.watchlist.entries()
        if len(current) != len(self._entries) or any(
            a.entry_id != b.entry_id for a, b in zip(current, self._entries)
        ):
            self.sync_structure()
            return
        self._entries = current
        if self._entries:
            self.dataChanged.emit(
                self.index(0, 0),
                self.index(len(self._entries) - 1, len(self.HEADERS) - 1),
            )

    def entry_at(self, row: int) -> WatchEntry | None:
        if 0 <= row < len(self._entries):
            return self._entries[row]
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._entries)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.HEADERS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.HEADERS[section]
        return None

    def flags(self, index: QModelIndex) -> Qt.ItemFlag:
        if not index.isValid():
            return Qt.ItemFlag.NoItemFlags
        base = Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
        col = index.column()
        if col == self.COL_FREEZE:
            return base | Qt.ItemFlag.ItemIsUserCheckable
        if col in (self.COL_LABEL, self.COL_TYPE, self.COL_VALUE):
            return base | Qt.ItemFlag.ItemIsEditable
        return base

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        entry = self._entries[index.row()]
        col = index.column()

        if col == self.COL_FREEZE and role == Qt.ItemDataRole.CheckStateRole:
            return Qt.CheckState.Checked if entry.frozen else Qt.CheckState.Unchecked

        if role == Qt.ItemDataRole.DisplayRole:
            if col == self.COL_FREEZE:
                return ""
            if col == self.COL_LABEL:
                return entry.label
            if col == self.COL_ADDRESS:
                return entry.location_str()
            if col == self.COL_TYPE:
                return entry.value_type.value
            if col == self.COL_VALUE:
                if entry.error:
                    return "??"
                return format_value(entry.last_value, entry.value_type, as_hex=entry.display_hex)
            if col == self.COL_STATUS:
                if entry.error:
                    return entry.error
                if entry.frozen:
                    return f"FROZEN ({format_value(entry.freeze_value, entry.value_type)})"
                if entry.last_resolved_address is not None:
                    return f"0x{entry.last_resolved_address:X}"
                return "Idle"

        if role == Qt.ItemDataRole.EditRole:
            if col == self.COL_LABEL:
                return entry.label
            if col == self.COL_TYPE:
                return entry.value_type.value
            if col == self.COL_VALUE:
                return format_value(entry.last_value, entry.value_type, as_hex=entry.display_hex)

        if role == Qt.ItemDataRole.ToolTipRole and entry.last_resolved_address is not None:
            return f"Resolved: 0x{entry.last_resolved_address:012X}"

        if role == Qt.ItemDataRole.FontRole and col in (self.COL_ADDRESS, self.COL_VALUE):
            return self._mono_font

        if role == Qt.ItemDataRole.ForegroundRole:
            if col == self.COL_ADDRESS:
                return QColor("#38bdf8") if entry.pointer_chain is None else QColor("#a78bfa")
            if col == self.COL_VALUE:
                if entry.error:
                    return QColor("#f87171")
                if entry.frozen:
                    return QColor("#34d399")
            if col == self.COL_STATUS:
                return QColor("#f87171") if entry.error else QColor("#94a3b8")

        return None

    def setData(self, index: QModelIndex, value: Any, role: int = Qt.ItemDataRole.EditRole) -> bool:
        if not index.isValid():
            return False
        entry = self._entries[index.row()]
        col = index.column()

        if col == self.COL_FREEZE and role == Qt.ItemDataRole.CheckStateRole:
            checked = value == Qt.CheckState.Checked or value == Qt.CheckState.Checked.value or bool(value)
            try:
                self.watchlist.set_frozen(entry.entry_id, checked, session=self._session)
                self.dataChanged.emit(index, self.index(index.row(), self.COL_STATUS))
                return True
            except Exception as exc:
                self.statusMessage.emit(f"Freeze error: {exc}")
                return False

        if role != Qt.ItemDataRole.EditRole:
            return False

        if col == self.COL_LABEL:
            text = str(value).strip()
            if text:
                entry.label = text
                self.dataChanged.emit(index, index)
                return True
            return False

        if col == self.COL_TYPE:
            try:
                entry.value_type = parse_value_type(str(value))
                self.watchlist.refresh_all(self._session)
                self.dataChanged.emit(
                    self.index(index.row(), 0),
                    self.index(index.row(), len(self.HEADERS) - 1),
                )
                return True
            except Exception as exc:
                self.statusMessage.emit(f"Invalid type: {exc}")
                return False

        if col == self.COL_VALUE:
            if self._session is None or not self._session.is_open:
                self.statusMessage.emit("Cannot write value: no process attached")
                return False
            try:
                self.watchlist.write_entry_value(
                    self._session,
                    entry.entry_id,
                    str(value),
                    is_hex=entry.display_hex,
                )
                self.dataChanged.emit(
                    self.index(index.row(), 0),
                    self.index(index.row(), len(self.HEADERS) - 1),
                )
                return True
            except Exception as exc:
                self.statusMessage.emit(f"Write failed: {exc}")
                return False

        return False
