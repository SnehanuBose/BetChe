"""Persistent watchlist (address table), JSON serialization, and value freezer."""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any
import uuid

from betche_core.pointer import resolve_pointer_chain
from betche_core.process import ProcessSession
from betche_core.types import (
    PointerChain,
    ValueType,
    WatchEntry,
    parse_value_input,
    parse_value_type,
)


class Watchlist:
    """Thread-safe address table managing direct addresses and pointer chains."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: list[WatchEntry] = []

    def entries(self) -> list[WatchEntry]:
        with self._lock:
            return list(self._entries)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def get(self, entry_id: str) -> WatchEntry | None:
        with self._lock:
            for item in self._entries:
                if item.entry_id == entry_id:
                    return item
            return None

    def add_address(
        self,
        address: int,
        value_type: ValueType | str,
        *,
        label: str = "Address",
        frozen: bool = False,
        freeze_value: Any = None,
        string_length: int = 64,
        byte_length: int = 8,
        display_hex: bool = False,
    ) -> WatchEntry:
        vtype = parse_value_type(value_type)
        entry = WatchEntry(
            entry_id=uuid.uuid4().hex[:10],
            label=label,
            value_type=vtype,
            address=int(address),
            pointer_chain=None,
            frozen=frozen,
            freeze_value=freeze_value,
            string_length=string_length,
            byte_length=byte_length,
            display_hex=display_hex,
        )
        with self._lock:
            self._entries.append(entry)
        return entry

    def add_pointer(
        self,
        pointer_chain: PointerChain,
        value_type: ValueType | str,
        *,
        label: str = "Pointer",
        frozen: bool = False,
        freeze_value: Any = None,
        string_length: int = 64,
        byte_length: int = 8,
        display_hex: bool = False,
    ) -> WatchEntry:
        vtype = parse_value_type(value_type)
        entry = WatchEntry(
            entry_id=uuid.uuid4().hex[:10],
            label=label,
            value_type=vtype,
            address=None,
            pointer_chain=pointer_chain,
            frozen=frozen,
            freeze_value=freeze_value,
            string_length=string_length,
            byte_length=byte_length,
            display_hex=display_hex,
        )
        with self._lock:
            self._entries.append(entry)
        return entry

    def remove(self, entry_id: str) -> bool:
        with self._lock:
            before = len(self._entries)
            self._entries = [e for e in self._entries if e.entry_id != entry_id]
            return len(self._entries) < before

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def resolve_entry_address(self, session: ProcessSession, entry: WatchEntry) -> int:
        if entry.pointer_chain is not None:
            return resolve_pointer_chain(session, entry.pointer_chain)
        if entry.address is not None:
            return entry.address
        raise ValueError(f"WatchEntry {entry.label!r} has no address or pointer chain")

    def refresh_all(self, session: ProcessSession | None) -> None:
        with self._lock:
            items = list(self._entries)

        if session is None or not session.is_open:
            for item in items:
                item.last_resolved_address = item.address
                item.last_value = None
                item.error = "Not attached"
            return

        if not session.is_alive():
            for item in items:
                item.last_resolved_address = None
                item.last_value = None
                item.error = "Process exited"
            return

        for item in items:
            try:
                addr = self.resolve_entry_address(session, item)
                read_len = (
                    item.byte_length
                    if item.value_type == ValueType.BYTES
                    else item.string_length
                )
                val = session.read_value(addr, item.value_type, length=read_len)
                item.last_resolved_address = addr
                item.last_value = val
                item.error = None
            except Exception as exc:
                item.last_resolved_address = None
                item.last_value = None
                item.error = str(exc)

    def write_entry_value(
        self,
        session: ProcessSession,
        entry_id: str,
        raw_value: Any,
        *,
        is_hex: bool = False,
    ) -> Any:
        entry = self.get(entry_id)
        if entry is None:
            raise KeyError(f"Unknown watchlist entry: {entry_id}")
        parsed = parse_value_input(raw_value, entry.value_type, is_hex=is_hex)
        addr = self.resolve_entry_address(session, entry)
        null_term = entry.value_type in (ValueType.UTF8, ValueType.UTF16)
        session.write_value(addr, entry.value_type, parsed, null_terminate=null_term)
        with self._lock:
            entry.last_resolved_address = addr
            entry.last_value = parsed
            entry.error = None
            if entry.frozen:
                entry.freeze_value = parsed
        return parsed

    def set_frozen(
        self,
        entry_id: str,
        frozen: bool,
        *,
        freeze_value: Any = None,
        session: ProcessSession | None = None,
    ) -> None:
        entry = self.get(entry_id)
        if entry is None:
            raise KeyError(f"Unknown watchlist entry: {entry_id}")
        with self._lock:
            entry.frozen = frozen
            if frozen:
                if freeze_value is not None:
                    entry.freeze_value = parse_value_input(freeze_value, entry.value_type)
                elif entry.freeze_value is None:
                    if session is not None and session.is_open:
                        addr = self.resolve_entry_address(session, entry)
                        read_len = (
                            entry.byte_length
                            if entry.value_type == ValueType.BYTES
                            else entry.string_length
                        )
                        entry.freeze_value = session.read_value(
                            addr, entry.value_type, length=read_len
                        )
                    elif entry.last_value is not None:
                        entry.freeze_value = entry.last_value

    def save_json(self, path: str | Path, *, target_process: str = "") -> Path:
        out_path = Path(path)
        with self._lock:
            payload = {
                "version": 1,
                "target_process": target_process,
                "entries": [e.to_dict() for e in self._entries],
            }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return out_path

    def load_json(self, path: str | Path, *, replace: bool = True) -> tuple[str, list[WatchEntry]]:
        in_path = Path(path)
        raw = json.loads(in_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or "entries" not in raw:
            raise ValueError("Invalid BetChe address table JSON format")
        loaded = [WatchEntry.from_dict(item) for item in raw["entries"]]
        for entry in loaded:
            if not entry.entry_id:
                entry.entry_id = uuid.uuid4().hex[:10]
        with self._lock:
            if replace:
                self._entries = loaded
            else:
                self._entries.extend(loaded)
        return str(raw.get("target_process", "")), loaded


class FreezeManager:
    """Periodic background writer that enforces frozen Watchlist values."""

    def __init__(self, watchlist: Watchlist, *, interval_s: float = 0.05) -> None:
        self.watchlist = watchlist
        self.interval_s = interval_s
        self._session: ProcessSession | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def attach(self, session: ProcessSession | None) -> None:
        with self._lock:
            self._session = session

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        with self._lock:
            if self.is_running:
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop, name="BetChe-FreezeLoop", daemon=True
            )
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        with self._lock:
            self._stop_event.set()
            t = self._thread
        if t is not None:
            t.join(timeout=timeout)
        with self._lock:
            self._thread = None

    def tick_once(self) -> int:
        """Execute one freeze pass synchronously; returns number of entries written."""
        with self._lock:
            session = self._session
        if session is None or not session.is_open or not session.can_write:
            return 0

        writes = 0
        for entry in self.watchlist.entries():
            if not entry.frozen or entry.freeze_value is None:
                continue
            try:
                addr = self.watchlist.resolve_entry_address(session, entry)
                null_term = entry.value_type in (ValueType.UTF8, ValueType.UTF16)
                session.write_value(addr, entry.value_type, entry.freeze_value, null_terminate=null_term)
                entry.last_resolved_address = addr
                entry.last_value = entry.freeze_value
                entry.error = None
                writes += 1
            except Exception as exc:
                entry.error = str(exc)
        return writes

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.tick_once()
            self._stop_event.wait(self.interval_s)
