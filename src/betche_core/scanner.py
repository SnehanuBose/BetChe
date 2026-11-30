"""Fast parallel memory scanner and iterative filter session."""

from __future__ import annotations

from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
import re
import threading
from typing import Any, Callable

import numpy as np

from betche_core.process import ProcessSession
from betche_core.types import (
    InvalidPatternError,
    MemoryRegion,
    ScanMode,
    ScanOptions,
    ScanResultItem,
    VALUE_TYPE_SPECS,
    ValueType,
    parse_value_input,
    parse_value_type,
)

ProgressCallback = Callable[[int, int], None]

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


@dataclass(frozen=True, slots=True)
class CompiledAoB:
    """Compiled Array-of-Bytes pattern supporting byte and nibble wildcards."""

    masks: bytes
    values: bytes
    pattern_len: int
    anchor_start: int
    anchor_bytes: bytes
    check_indices: tuple[int, ...]
    fallback_regex: re.Pattern[bytes] | None = None

    @property
    def is_exact(self) -> bool:
        return len(self.check_indices) == 0 and self.fallback_regex is None


def _parse_aob_token(token: str) -> tuple[int, int]:
    t = token.strip()
    if t in ("?", "??"):
        return 0x00, 0x00
    if len(t) != 2:
        raise InvalidPatternError(f"Invalid AoB byte token: {token!r}")

    hi, lo = t[0], t[1]
    mask = 0
    val = 0
    if hi != "?":
        if hi not in _HEX_DIGITS:
            raise InvalidPatternError(f"Invalid hex digit in AoB token: {token!r}")
        mask |= 0xF0
        val |= int(hi, 16) << 4
    if lo != "?":
        if lo not in _HEX_DIGITS:
            raise InvalidPatternError(f"Invalid hex digit in AoB token: {token!r}")
        mask |= 0x0F
        val |= int(lo, 16)
    return mask, val


def _build_nibble_regex(masks: bytes, values: bytes) -> re.Pattern[bytes]:
    parts: list[bytes] = []
    for mask, val in zip(masks, values):
        if mask == 0x00:
            parts.append(b".")
        elif mask == 0xFF:
            parts.append(re.escape(bytes([val])))
        else:
            allowed = bytes(b for b in range(256) if (b & mask) == val)
            parts.append(b"[" + re.escape(allowed) + b"]")
    return re.compile(b"".join(parts), re.DOTALL)


def compile_aob_pattern(pattern: str | bytes | bytearray) -> CompiledAoB:
    """Compile an AoB pattern string (e.g. '48 8B ? ? 90' or '4? ?8') or raw bytes."""
    if isinstance(pattern, (bytes, bytearray)):
        raw = bytes(pattern)
        if not raw:
            raise InvalidPatternError("Byte pattern cannot be empty")
        masks = b"\xff" * len(raw)
        return CompiledAoB(
            masks=masks,
            values=raw,
            pattern_len=len(raw),
            anchor_start=0,
            anchor_bytes=raw,
            check_indices=(),
        )

    cleaned = pattern.replace(",", " ").strip()
    if not cleaned:
        raise InvalidPatternError("AoB pattern cannot be empty")

    if " " in cleaned or "\t" in cleaned:
        tokens = cleaned.split()
    else:
        if len(cleaned) % 2 != 0:
            raise InvalidPatternError(
                f"Compact AoB pattern must have an even number of characters: {pattern!r}"
            )
        tokens = [cleaned[i : i + 2] for i in range(0, len(cleaned), 2)]

    masks_list: list[int] = []
    vals_list: list[int] = []
    for tok in tokens:
        m, v = _parse_aob_token(tok)
        masks_list.append(m)
        vals_list.append(v)

    masks = bytes(masks_list)
    values = bytes(vals_list)
    plen = len(masks)

    # Find longest contiguous run of exact bytes (mask == 0xFF) for fast C memmem pre-filtering.
    best_start = -1
    best_len = 0
    cur_start = -1
    cur_len = 0
    for i, m in enumerate(masks):
        if m == 0xFF:
            if cur_len == 0:
                cur_start = i
            cur_len += 1
            if cur_len > best_len:
                best_start = cur_start
                best_len = cur_len
        else:
            cur_len = 0

    if best_len > 0:
        anchor_start = best_start
        anchor_bytes = values[best_start : best_start + best_len]
        check_indices = tuple(
            i for i in range(plen) if not (best_start <= i < best_start + best_len) and masks[i] != 0x00
        )
        return CompiledAoB(
            masks=masks,
            values=values,
            pattern_len=plen,
            anchor_start=anchor_start,
            anchor_bytes=anchor_bytes,
            check_indices=check_indices,
        )

    # Every byte contains a wildcard nibble or full wildcard.
    return CompiledAoB(
        masks=masks,
        values=values,
        pattern_len=plen,
        anchor_start=0,
        anchor_bytes=b"",
        check_indices=tuple(i for i in range(plen) if masks[i] != 0x00),
        fallback_regex=_build_nibble_regex(masks, values),
    )


def search_aob_buffer(
    buf: bytes,
    compiled: CompiledAoB,
    *,
    alignment: int = 1,
    max_start_offset: int | None = None,
) -> list[int]:
    """Return matching byte offsets inside buf for a CompiledAoB pattern."""
    plen = compiled.pattern_len
    limit = len(buf) - plen + 1
    if max_start_offset is not None:
        limit = min(limit, max_start_offset)
    if limit <= 0:
        return []

    hits: list[int] = []
    if compiled.fallback_regex is not None:
        pos = 0
        regex = compiled.fallback_regex
        while pos < limit:
            match = regex.search(buf, pos)
            if match is None:
                break
            start = match.start()
            if start >= limit:
                break
            if alignment <= 1 or (start % alignment == 0):
                hits.append(start)
            pos = start + (alignment if alignment > 1 and start % alignment == 0 else 1)
        return hits

    anchor = compiled.anchor_bytes
    anchor_off = compiled.anchor_start
    masks = compiled.masks
    values = compiled.values
    check_indices = compiled.check_indices

    search_limit = limit + anchor_off + len(anchor) - 1
    pos = anchor_off
    while True:
        found = buf.find(anchor, pos, search_limit)
        if found == -1:
            break
        start = found - anchor_off
        if start >= limit:
            break
        if alignment <= 1 or (start % alignment == 0):
            if not check_indices or all((buf[start + i] & masks[i]) == values[i] for i in check_indices):
                hits.append(start)
        pos = found + 1
    return hits


def _build_string_regex(query: str, encoding: str) -> re.Pattern[bytes]:
    parts: list[bytes] = []
    for ch in query:
        variants = {ch, ch.lower(), ch.upper()}
        encoded_variants = []
        for var in variants:
            try:
                encoded_variants.append(var.encode(encoding))
            except UnicodeEncodeError:
                pass
        unique = list(dict.fromkeys(encoded_variants))
        if len(unique) == 1:
            parts.append(re.escape(unique[0]))
        else:
            parts.append(b"(?:" + b"|".join(re.escape(u) for u in unique) + b")")
    return re.compile(b"".join(parts), re.DOTALL)


def search_string_buffer(
    buf: bytes,
    query: str,
    *,
    value_type: ValueType,
    case_sensitive: bool = True,
    alignment: int = 1,
    max_start_offset: int | None = None,
) -> list[int]:
    """Search buf for UTF-8 or UTF-16-LE string occurrences."""
    if not query:
        raise InvalidPatternError("String query cannot be empty")
    encoding = "utf-8" if value_type == ValueType.UTF8 else "utf-16-le"
    exact_bytes = query.encode(encoding)
    plen = len(exact_bytes)
    limit = len(buf) - plen + 1
    if max_start_offset is not None:
        limit = min(limit, max_start_offset)
    if limit <= 0:
        return []

    hits: list[int] = []
    if case_sensitive:
        search_end = limit + plen - 1
        pos = 0
        while True:
            idx = buf.find(exact_bytes, pos, search_end)
            if idx == -1 or idx >= limit:
                break
            if alignment <= 1 or (idx % alignment == 0):
                hits.append(idx)
            pos = idx + 1
        return hits

    regex = _build_string_regex(query, encoding)
    pos = 0
    while pos < limit:
        match = regex.search(buf, pos)
        if match is None:
            break
        start = match.start()
        if start >= limit:
            break
        if alignment <= 1 or (start % alignment == 0):
            hits.append(start)
        pos = start + 1
    return hits


def _filter_regions(session: ProcessSession, options: ScanOptions) -> list[MemoryRegion]:
    regions = session.query_regions(
        readable_only=True,
        writable_only=options.writable_only,
        executable_only=options.executable_only,
        start_address=options.start_address,
        end_address=options.end_address,
    )
    filtered: list[MemoryRegion] = []
    for r in regions:
        if r.is_private and not options.include_private:
            continue
        if r.is_image and not options.include_image:
            continue
        if r.is_mapped and not options.include_mapped:
            continue
        if r.region_size <= 0:
            continue
        filtered.append(r)
    return filtered


def _iter_chunk_tasks(
    regions: list[MemoryRegion],
    chunk_size: int,
    overlap: int,
) -> list[tuple[int, int, int]]:
    """Split memory regions into (chunk_base, read_size, valid_start_limit) tasks."""
    tasks: list[tuple[int, int, int]] = []
    for reg in regions:
        offset = 0
        reg_size = reg.region_size
        while offset < reg_size:
            core_len = min(chunk_size, reg_size - offset)
            read_len = min(core_len + overlap, reg_size - offset)
            tasks.append((reg.base_address + offset, read_len, core_len))
            offset += core_len
    return tasks


def _scan_numeric_buffer(
    buf: bytes | bytearray,
    chunk_base: int,
    valid_limit: int,
    *,
    dtype: np.dtype[Any],
    elem_size: int,
    alignment: int,
    mode: ScanMode,
    target_val: Any,
    range_hi: Any = None,
    float_epsilon: float | None = None,
    is_float: bool = False,
) -> tuple[np.ndarray, np.ndarray]:
    """Vectorized NumPy scan across alignment offsets within a chunk buffer."""
    addr_parts: list[np.ndarray] = []
    val_parts: list[np.ndarray] = []
    step = max(1, min(alignment, elem_size))
    mv = memoryview(buf)
    buf_len = len(buf)

    for align_off in range(0, elem_size, step):
        if align_off >= valid_limit or align_off + elem_size > buf_len:
            break
        max_elems_by_valid = (valid_limit - 1 - align_off) // elem_size + 1
        max_elems_by_buf = (buf_len - align_off) // elem_size
        count = min(max_elems_by_valid, max_elems_by_buf)
        if count <= 0:
            continue
        byte_end = align_off + count * elem_size
        arr = np.frombuffer(mv[align_off:byte_end], dtype=dtype)

        if mode == ScanMode.EXACT:
            if is_float and float_epsilon is not None:
                mask = np.isfinite(arr) & (np.abs(arr - target_val) <= float_epsilon)
            else:
                mask = arr == target_val
        elif mode == ScanMode.RANGE:
            lo, hi = target_val, range_hi
            if is_float:
                mask = np.isfinite(arr) & (arr >= lo) & (arr <= hi)
            else:
                mask = (arr >= lo) & (arr <= hi)
        else:
            raise ValueError(f"Unsupported direct buffer scan mode: {mode}")

        idx = np.flatnonzero(mask)
        if idx.size > 0:
            addrs = (chunk_base + align_off) + idx.astype(np.uint64) * elem_size
            addr_parts.append(addrs)
            val_parts.append(arr[idx].copy())

    if not addr_parts:
        return np.empty(0, dtype=np.uint64), np.empty(0, dtype=dtype)
    if len(addr_parts) == 1:
        return addr_parts[0], val_parts[0]

    all_addrs = np.concatenate(addr_parts)
    all_vals = np.concatenate(val_parts)
    order = np.argsort(all_addrs, kind="mergesort")
    return all_addrs[order], all_vals[order]


def _coalesce_address_spans(
    addresses: np.ndarray,
    item_size: int,
    *,
    max_gap: int = 4096,
    max_span: int = 65536,
) -> list[tuple[int, int, int, int]]:
    """Group sorted uint64 addresses into bounded ReadProcessMemory spans using NumPy."""
    n = int(addresses.size)
    if n == 0:
        return []
    if n == 1:
        return [(0, 1, int(addresses[0]), item_size)]

    diffs = np.diff(addresses)
    split_indices = np.flatnonzero(diffs > max_gap) + 1
    boundaries = np.concatenate(([0], split_indices, [n]))

    spans: list[tuple[int, int, int, int]] = []
    for b_idx in range(len(boundaries) - 1):
        seg_start = int(boundaries[b_idx])
        seg_end = int(boundaries[b_idx + 1])
        cur = seg_start
        while cur < seg_end:
            base_addr = int(addresses[cur])
            limit_addr = base_addr + max_span - item_size
            if int(addresses[seg_end - 1]) <= limit_addr:
                end_idx = seg_end
            else:
                # Binary search within the current contiguous segment
                rel_end = int(np.searchsorted(addresses[cur:seg_end], limit_addr, side="right"))
                end_idx = cur + max(1, rel_end)
            span_len = int(addresses[end_idx - 1]) - base_addr + item_size
            spans.append((cur, end_idx, base_addr, span_len))
            cur = end_idx
    return spans


def _compare_numeric_arrays(
    curr: np.ndarray,
    prev: np.ndarray,
    mode: ScanMode,
    *,
    target_val: Any = None,
    range_hi: Any = None,
    is_float: bool = False,
    float_epsilon: float | None = None,
) -> np.ndarray:
    """Compare current and previous numeric NumPy arrays according to ScanMode."""
    if mode == ScanMode.EXACT:
        if is_float and float_epsilon is not None:
            return np.isfinite(curr) & (np.abs(curr - target_val) <= float_epsilon)
        return curr == target_val
    if mode == ScanMode.RANGE:
        mask = (curr >= target_val) & (curr <= range_hi)
        return (np.isfinite(curr) & mask) if is_float else mask
    if mode == ScanMode.INCREASED:
        mask = curr > prev
        return (np.isfinite(curr) & np.isfinite(prev) & mask) if is_float else mask
    if mode == ScanMode.DECREASED:
        mask = curr < prev
        return (np.isfinite(curr) & np.isfinite(prev) & mask) if is_float else mask
    if mode == ScanMode.CHANGED:
        if is_float:
            both_nan = np.isnan(curr) & np.isnan(prev)
            if float_epsilon is not None:
                return ~both_nan & (np.abs(curr - prev) > float_epsilon)
            return ~both_nan & (curr != prev)
        return curr != prev
    if mode == ScanMode.UNCHANGED:
        if is_float:
            both_nan = np.isnan(curr) & np.isnan(prev)
            if float_epsilon is not None:
                return both_nan | (np.isfinite(curr) & np.isfinite(prev) & (np.abs(curr - prev) <= float_epsilon))
            return both_nan | (curr == prev)
        return curr == prev
    raise ValueError(f"Unsupported comparison scan mode: {mode}")


class MemoryScanner:
    """Stateless parallel scanner utility + factory for interactive ScanSession."""

    def __init__(self, session: ProcessSession) -> None:
        self.session = session

    def create_session(
        self,
        value_type: ValueType | str,
        options: ScanOptions | None = None,
    ) -> ScanSession:
        return ScanSession(self.session, parse_value_type(value_type), options=options)

    def scan_aob(
        self,
        pattern: str | bytes,
        *,
        options: ScanOptions | None = None,
        cancel_event: threading.Event | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> list[int]:
        """Convenience one-shot AoB scan returning matching addresses."""
        opts = options or ScanOptions(writable_only=False, executable_only=False)
        sess = ScanSession(self.session, ValueType.BYTES, options=opts)
        sess.first_scan(pattern, mode=ScanMode.EXACT, cancel_event=cancel_event, on_progress=on_progress)
        return sess.addresses.tolist()


class ScanSession:
    """Stateful First-Scan / Next-Scan memory scanning session."""

    def __init__(
        self,
        session: ProcessSession,
        value_type: ValueType | str,
        *,
        options: ScanOptions | None = None,
    ) -> None:
        self.session = session
        self.value_type = parse_value_type(value_type)
        self.options = options or ScanOptions()
        self.spec = VALUE_TYPE_SPECS[self.value_type]

        self._addresses: np.ndarray = np.empty(0, dtype=np.uint64)
        self._values: np.ndarray | list[bytes] = np.empty(0, dtype=np.uint8)
        self._prev_values: np.ndarray | list[bytes] = np.empty(0, dtype=np.uint8)
        self._snapshot_chunks: list[tuple[int, bytes]] | None = None
        self._has_scanned = False
        self._item_byte_len = self.spec.size
        self._compiled_aob: CompiledAoB | None = None
        self._string_query: str | None = None

    @property
    def has_scanned(self) -> bool:
        return self._has_scanned

    @property
    def is_unknown_snapshot(self) -> bool:
        return self._snapshot_chunks is not None

    @property
    def result_count(self) -> int:
        if self._snapshot_chunks is not None:
            # Estimate total aligned slots in unknown snapshot
            step = self._effective_alignment()
            return sum(len(buf) // step for _, buf in self._snapshot_chunks)
        return int(self._addresses.size)

    @property
    def addresses(self) -> np.ndarray:
        return self._addresses

    def reset(self) -> None:
        self._addresses = np.empty(0, dtype=np.uint64)
        self._values = np.empty(0, dtype=np.uint8)
        self._prev_values = np.empty(0, dtype=np.uint8)
        self._snapshot_chunks = None
        self._has_scanned = False
        self._compiled_aob = None
        self._string_query = None

    def _effective_alignment(self) -> int:
        if self.options.alignment is not None and self.options.alignment >= 1:
            return self.options.alignment
        if self.spec.is_numeric:
            return self.spec.size
        return 1

    def _worker_count(self, task_count: int) -> int:
        if self.options.max_workers is not None and self.options.max_workers > 0:
            return min(self.options.max_workers, max(1, task_count))
        return min(max(2, os.cpu_count() or 4), max(1, task_count), 16)

    def first_scan(
        self,
        value: Any = None,
        *,
        mode: ScanMode | str = ScanMode.EXACT,
        max_value: Any = None,
        cancel_event: threading.Event | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> int:
        """Execute initial scan across filtered virtual memory regions."""
        scan_mode = ScanMode(mode)
        self.reset()

        if scan_mode == ScanMode.UNKNOWN:
            if not self.spec.is_numeric:
                raise InvalidPatternError("Unknown initial scan is only supported for numeric types")
            return self._first_scan_unknown(cancel_event=cancel_event, on_progress=on_progress)

        if scan_mode not in (ScanMode.EXACT, ScanMode.RANGE):
            raise InvalidPatternError(
                f"First scan requires exact, range, or unknown mode (got {scan_mode.value})"
            )

        regions = _filter_regions(self.session, self.options)
        total_bytes = sum(r.region_size for r in regions)
        if on_progress:
            on_progress(0, total_bytes)

        if not regions:
            self._has_scanned = True
            return 0

        if self.spec.is_numeric:
            return self._first_scan_numeric(
                regions,
                total_bytes,
                scan_mode,
                value,
                max_value,
                cancel_event=cancel_event,
                on_progress=on_progress,
            )
        if scan_mode != ScanMode.EXACT:
            raise InvalidPatternError("Bytes/String first scan only supports exact mode")
        if self.value_type == ValueType.BYTES:
            return self._first_scan_aob(
                regions,
                total_bytes,
                value,
                cancel_event=cancel_event,
                on_progress=on_progress,
            )
        return self._first_scan_string(
            regions,
            total_bytes,
            str(value),
            cancel_event=cancel_event,
            on_progress=on_progress,
        )

    def _first_scan_unknown(
        self,
        *,
        cancel_event: threading.Event | None,
        on_progress: ProgressCallback | None,
    ) -> int:
        regions = _filter_regions(self.session, self.options)
        total_bytes = sum(r.region_size for r in regions)
        tasks = _iter_chunk_tasks(regions, self.options.chunk_size, overlap=0)
        snapshots: list[tuple[int, bytes]] = []
        done_bytes = 0
        lock = threading.Lock()

        def worker(task: tuple[int, int, int]) -> tuple[int, bytes] | None:
            nonlocal done_bytes
            if cancel_event and cancel_event.is_set():
                return None
            base, read_len, core_len = task
            buf = self.session.try_read_buffer(base, read_len)
            with lock:
                done_bytes += core_len
                if on_progress:
                    on_progress(done_bytes, total_bytes)
            if buf is None:
                return None
            return (base, bytes(buf))

        with ThreadPoolExecutor(max_workers=self._worker_count(len(tasks))) as pool:
            for res in pool.map(worker, tasks):
                if res is not None:
                    snapshots.append(res)

        if cancel_event and cancel_event.is_set():
            self.reset()
            return 0

        snapshots.sort(key=lambda item: item[0])
        self._snapshot_chunks = snapshots
        self._has_scanned = True
        return self.result_count

    def _first_scan_numeric(
        self,
        regions: list[MemoryRegion],
        total_bytes: int,
        mode: ScanMode,
        value: Any,
        max_value: Any,
        *,
        cancel_event: threading.Event | None,
        on_progress: ProgressCallback | None,
    ) -> int:
        assert self.spec.numpy_dtype is not None
        dtype = np.dtype(self.spec.numpy_dtype)
        elem_size = self.spec.size
        alignment = self._effective_alignment()

        parsed_lo = parse_value_input(value, self.value_type)
        parsed_hi = parse_value_input(max_value, self.value_type) if mode == ScanMode.RANGE else None
        if mode == ScanMode.RANGE and parsed_lo > parsed_hi:
            parsed_lo, parsed_hi = parsed_hi, parsed_lo

        tasks = _iter_chunk_tasks(regions, self.options.chunk_size, overlap=elem_size - 1)
        done_bytes = 0
        lock = threading.Lock()

        def worker(task: tuple[int, int, int]) -> tuple[np.ndarray, np.ndarray]:
            nonlocal done_bytes
            if cancel_event and cancel_event.is_set():
                return np.empty(0, dtype=np.uint64), np.empty(0, dtype=dtype)
            base, read_len, core_len = task
            buf = self.session.try_read_buffer(base, read_len)
            with lock:
                done_bytes += core_len
                if on_progress:
                    on_progress(done_bytes, total_bytes)
            if buf is None:
                return np.empty(0, dtype=np.uint64), np.empty(0, dtype=dtype)
            return _scan_numeric_buffer(
                buf,
                base,
                core_len,
                dtype=dtype,
                elem_size=elem_size,
                alignment=alignment,
                mode=mode,
                target_val=parsed_lo,
                range_hi=parsed_hi,
                float_epsilon=self.options.float_epsilon,
                is_float=self.spec.is_float,
            )

        addr_chunks: list[np.ndarray] = []
        val_chunks: list[np.ndarray] = []
        with ThreadPoolExecutor(max_workers=self._worker_count(len(tasks))) as pool:
            for addrs, vals in pool.map(worker, tasks):
                if addrs.size > 0:
                    addr_chunks.append(addrs)
                    val_chunks.append(vals)

        if cancel_event and cancel_event.is_set():
            self.reset()
            return 0

        if addr_chunks:
            all_addrs = np.concatenate(addr_chunks)
            all_vals = np.concatenate(val_chunks)
            order = np.argsort(all_addrs, kind="mergesort")
            self._addresses = all_addrs[order]
            self._values = all_vals[order]
            self._prev_values = self._values.copy()
        else:
            self._addresses = np.empty(0, dtype=np.uint64)
            self._values = np.empty(0, dtype=dtype)
            self._prev_values = np.empty(0, dtype=dtype)

        self._has_scanned = True
        return int(self._addresses.size)

    def _first_scan_aob(
        self,
        regions: list[MemoryRegion],
        total_bytes: int,
        pattern: str | bytes,
        *,
        cancel_event: threading.Event | None,
        on_progress: ProgressCallback | None,
    ) -> int:
        compiled = compile_aob_pattern(pattern)
        self._compiled_aob = compiled
        self._item_byte_len = compiled.pattern_len
        alignment = self._effective_alignment()
        tasks = _iter_chunk_tasks(regions, self.options.chunk_size, overlap=compiled.pattern_len - 1)
        done_bytes = 0
        lock = threading.Lock()

        def worker(task: tuple[int, int, int]) -> tuple[list[int], list[bytes]]:
            nonlocal done_bytes
            if cancel_event and cancel_event.is_set():
                return [], []
            base, read_len, core_len = task
            buf = self.session.try_read_buffer(base, read_len)
            with lock:
                done_bytes += core_len
                if on_progress:
                    on_progress(done_bytes, total_bytes)
            if buf is None:
                return [], []
            raw_bytes = bytes(buf)
            offsets = search_aob_buffer(
                raw_bytes,
                compiled,
                alignment=alignment,
                max_start_offset=core_len,
            )
            addrs = [base + off for off in offsets]
            blobs = [raw_bytes[off : off + compiled.pattern_len] for off in offsets]
            return addrs, blobs

        all_addrs: list[int] = []
        all_blobs: list[bytes] = []
        with ThreadPoolExecutor(max_workers=self._worker_count(len(tasks))) as pool:
            for addrs, blobs in pool.map(worker, tasks):
                all_addrs.extend(addrs)
                all_blobs.extend(blobs)

        if cancel_event and cancel_event.is_set():
            self.reset()
            return 0

        paired = sorted(zip(all_addrs, all_blobs), key=lambda x: x[0])
        self._addresses = np.array([p[0] for p in paired], dtype=np.uint64)
        self._values = [p[1] for p in paired]
        self._prev_values = list(self._values)
        self._has_scanned = True
        return int(self._addresses.size)

    def _first_scan_string(
        self,
        regions: list[MemoryRegion],
        total_bytes: int,
        query: str,
        *,
        cancel_event: threading.Event | None,
        on_progress: ProgressCallback | None,
    ) -> int:
        if not query:
            raise InvalidPatternError("String query cannot be empty")
        self._string_query = query
        encoding = "utf-8" if self.value_type == ValueType.UTF8 else "utf-16-le"
        byte_len = len(query.encode(encoding))
        self._item_byte_len = byte_len
        alignment = self._effective_alignment()
        tasks = _iter_chunk_tasks(regions, self.options.chunk_size, overlap=max(0, byte_len - 1))
        done_bytes = 0
        lock = threading.Lock()

        def worker(task: tuple[int, int, int]) -> tuple[list[int], list[bytes]]:
            nonlocal done_bytes
            if cancel_event and cancel_event.is_set():
                return [], []
            base, read_len, core_len = task
            buf = self.session.try_read_buffer(base, read_len)
            with lock:
                done_bytes += core_len
                if on_progress:
                    on_progress(done_bytes, total_bytes)
            if buf is None:
                return [], []
            raw_bytes = bytes(buf)
            offsets = search_string_buffer(
                raw_bytes,
                query,
                value_type=self.value_type,
                case_sensitive=self.options.case_sensitive,
                alignment=alignment,
                max_start_offset=core_len,
            )
            addrs = [base + off for off in offsets]
            blobs = [raw_bytes[off : off + byte_len] for off in offsets]
            return addrs, blobs

        all_addrs: list[int] = []
        all_blobs: list[bytes] = []
        with ThreadPoolExecutor(max_workers=self._worker_count(len(tasks))) as pool:
            for addrs, blobs in pool.map(worker, tasks):
                all_addrs.extend(addrs)
                all_blobs.extend(blobs)

        if cancel_event and cancel_event.is_set():
            self.reset()
            return 0

        paired = sorted(zip(all_addrs, all_blobs), key=lambda x: x[0])
        self._addresses = np.array([p[0] for p in paired], dtype=np.uint64)
        self._values = [p[1] for p in paired]
        self._prev_values = list(self._values)
        self._has_scanned = True
        return int(self._addresses.size)

    def next_scan(
        self,
        value: Any = None,
        *,
        mode: ScanMode | str = ScanMode.EXACT,
        max_value: Any = None,
        cancel_event: threading.Event | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> int:
        """Filter existing results or unknown-initial snapshot using ScanMode."""
        if not self._has_scanned:
            raise RuntimeError("Cannot run next_scan before first_scan")

        scan_mode = ScanMode(mode)
        if scan_mode == ScanMode.UNKNOWN:
            raise InvalidPatternError("ScanMode.UNKNOWN is only valid for first_scan")

        if self._snapshot_chunks is not None:
            return self._next_scan_from_snapshot(
                scan_mode,
                value,
                max_value,
                cancel_event=cancel_event,
                on_progress=on_progress,
            )

        if self._addresses.size == 0:
            if on_progress:
                on_progress(1, 1)
            return 0

        if self.spec.is_numeric:
            return self._next_scan_numeric(
                scan_mode,
                value,
                max_value,
                cancel_event=cancel_event,
                on_progress=on_progress,
            )
        return self._next_scan_blobs(
            scan_mode,
            value,
            cancel_event=cancel_event,
            on_progress=on_progress,
        )

    def _next_scan_from_snapshot(
        self,
        mode: ScanMode,
        value: Any,
        max_value: Any,
        *,
        cancel_event: threading.Event | None,
        on_progress: ProgressCallback | None,
    ) -> int:
        assert self._snapshot_chunks is not None
        assert self.spec.numpy_dtype is not None
        dtype = np.dtype(self.spec.numpy_dtype)
        elem_size = self.spec.size
        alignment = self._effective_alignment()
        step = max(1, min(alignment, elem_size))

        parsed_lo = parse_value_input(value, self.value_type) if mode in (ScanMode.EXACT, ScanMode.RANGE) else None
        parsed_hi = parse_value_input(max_value, self.value_type) if mode == ScanMode.RANGE else None
        if mode == ScanMode.RANGE and parsed_lo > parsed_hi:
            parsed_lo, parsed_hi = parsed_hi, parsed_lo

        snapshots = self._snapshot_chunks
        total_bytes = sum(len(buf) for _, buf in snapshots)
        done_bytes = 0
        lock = threading.Lock()

        def worker(item: tuple[int, bytes]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
            nonlocal done_bytes
            base, prev_buf = item
            if cancel_event and cancel_event.is_set():
                return (
                    np.empty(0, dtype=np.uint64),
                    np.empty(0, dtype=dtype),
                    np.empty(0, dtype=dtype),
                )
            curr_buf = self.session.try_read_bytes(base, len(prev_buf))
            with lock:
                done_bytes += len(prev_buf)
                if on_progress:
                    on_progress(done_bytes, total_bytes)
            if curr_buf is None or len(curr_buf) < elem_size:
                return (
                    np.empty(0, dtype=np.uint64),
                    np.empty(0, dtype=dtype),
                    np.empty(0, dtype=dtype),
                )

            addr_parts: list[np.ndarray] = []
            curr_parts: list[np.ndarray] = []
            prev_parts: list[np.ndarray] = []
            mv_curr = memoryview(curr_buf)
            mv_prev = memoryview(prev_buf)
            nbytes = min(len(curr_buf), len(prev_buf))

            for align_off in range(0, elem_size, step):
                count = (nbytes - align_off) // elem_size
                if count <= 0:
                    continue
                end = align_off + count * elem_size
                curr_arr = np.frombuffer(mv_curr[align_off:end], dtype=dtype)
                prev_arr = np.frombuffer(mv_prev[align_off:end], dtype=dtype)
                mask = _compare_numeric_arrays(
                    curr_arr,
                    prev_arr,
                    mode,
                    target_val=parsed_lo,
                    range_hi=parsed_hi,
                    is_float=self.spec.is_float,
                    float_epsilon=self.options.float_epsilon,
                )
                idx = np.flatnonzero(mask)
                if idx.size > 0:
                    addr_parts.append((base + align_off) + idx.astype(np.uint64) * elem_size)
                    curr_parts.append(curr_arr[idx].copy())
                    prev_parts.append(prev_arr[idx].copy())

            if not addr_parts:
                return (
                    np.empty(0, dtype=np.uint64),
                    np.empty(0, dtype=dtype),
                    np.empty(0, dtype=dtype),
                )
            if len(addr_parts) == 1:
                return addr_parts[0], curr_parts[0], prev_parts[0]
            addrs = np.concatenate(addr_parts)
            currs = np.concatenate(curr_parts)
            prevs = np.concatenate(prev_parts)
            order = np.argsort(addrs, kind="mergesort")
            return addrs[order], currs[order], prevs[order]

        all_addrs: list[np.ndarray] = []
        all_curr: list[np.ndarray] = []
        all_prev: list[np.ndarray] = []
        with ThreadPoolExecutor(max_workers=self._worker_count(len(snapshots))) as pool:
            for addrs, currs, prevs in pool.map(worker, snapshots):
                if addrs.size > 0:
                    all_addrs.append(addrs)
                    all_curr.append(currs)
                    all_prev.append(prevs)

        if all_addrs:
            addrs = np.concatenate(all_addrs)
            currs = np.concatenate(all_curr)
            prevs = np.concatenate(all_prev)
            order = np.argsort(addrs, kind="mergesort")
            self._addresses = addrs[order]
            self._values = currs[order]
            self._prev_values = prevs[order]
        else:
            self._addresses = np.empty(0, dtype=np.uint64)
            self._values = np.empty(0, dtype=dtype)
            self._prev_values = np.empty(0, dtype=dtype)

        # Materialized — release large snapshot memory
        self._snapshot_chunks = None
        return int(self._addresses.size)

    def _read_coalesced_numeric(
        self,
        addresses: np.ndarray,
        dtype: np.dtype[Any],
        elem_size: int,
        *,
        cancel_event: threading.Event | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> tuple[np.ndarray, np.ndarray, bool]:
        """Coalesce nearby reads and unpack numeric values directly into NumPy arrays."""
        n = int(addresses.size)
        if n == 0:
            return np.empty(0, dtype=bool), np.empty(0, dtype=dtype), False

        spans = _coalesce_address_spans(addresses, elem_size)
        valid_mask = np.zeros(n, dtype=bool)
        out_bytes = np.empty((n, elem_size), dtype=np.uint8)
        elem_offsets = np.arange(elem_size, dtype=np.intp)[None, :]
        processed = 0

        for s_idx, e_idx, base_addr, span_len in spans:
            if cancel_event and cancel_event.is_set():
                return valid_mask, np.empty(0, dtype=dtype), True
            blob = self.session.try_read_buffer(base_addr, span_len)
            if blob is not None:
                blob_u8 = np.frombuffer(blob, dtype=np.uint8)
                rel = (addresses[s_idx:e_idx] - base_addr).astype(np.intp)
                out_bytes[s_idx:e_idx] = blob_u8[rel[:, None] + elem_offsets]
                valid_mask[s_idx:e_idx] = True
            else:
                for i in range(s_idx, e_idx):
                    one = self.session.try_read_buffer(int(addresses[i]), elem_size)
                    if one is not None:
                        out_bytes[i] = np.frombuffer(one, dtype=np.uint8)
                        valid_mask[i] = True
            processed += e_idx - s_idx
            if on_progress:
                on_progress(processed, n)

        return valid_mask, out_bytes.view(dtype).ravel(), False

    def _read_coalesced_values(
        self,
        addresses: np.ndarray,
        item_size: int,
        *,
        cancel_event: threading.Event | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> tuple[np.ndarray, list[bytes | None], bool]:
        """Coalesce nearby ReadProcessMemory calls for variable-length bytes/string items."""
        n = int(addresses.size)
        if n == 0:
            return np.empty(0, dtype=bool), [], False

        spans = _coalesce_address_spans(addresses, item_size)
        valid_mask = np.zeros(n, dtype=bool)
        raw_items: list[bytes | None] = [None] * n
        processed = 0

        for s_idx, e_idx, base_addr, span_len in spans:
            if cancel_event and cancel_event.is_set():
                return valid_mask, raw_items, True
            blob = self.session.try_read_bytes(base_addr, span_len)
            if blob is not None:
                for i in range(s_idx, e_idx):
                    rel = int(addresses[i]) - base_addr
                    raw_items[i] = blob[rel : rel + item_size]
                    valid_mask[i] = True
            else:
                for i in range(s_idx, e_idx):
                    one = self.session.try_read_bytes(int(addresses[i]), item_size)
                    if one is not None:
                        raw_items[i] = one
                        valid_mask[i] = True
            processed += e_idx - s_idx
            if on_progress:
                on_progress(processed, n)

        return valid_mask, raw_items, False

    def _next_scan_numeric(
        self,
        mode: ScanMode,
        value: Any,
        max_value: Any,
        *,
        cancel_event: threading.Event | None,
        on_progress: ProgressCallback | None,
    ) -> int:
        assert self.spec.numpy_dtype is not None
        dtype = np.dtype(self.spec.numpy_dtype)
        elem_size = self.spec.size

        parsed_lo = parse_value_input(value, self.value_type) if mode in (ScanMode.EXACT, ScanMode.RANGE) else None
        parsed_hi = parse_value_input(max_value, self.value_type) if mode == ScanMode.RANGE else None
        if mode == ScanMode.RANGE and parsed_lo > parsed_hi:
            parsed_lo, parsed_hi = parsed_hi, parsed_lo

        if cancel_event and cancel_event.is_set():
            return int(self._addresses.size)

        valid_mask, all_curr, cancelled = self._read_coalesced_numeric(
            self._addresses,
            dtype,
            elem_size,
            cancel_event=cancel_event,
            on_progress=on_progress,
        )
        if cancelled:
            return int(self._addresses.size)
        if not np.any(valid_mask):
            self._addresses = np.empty(0, dtype=np.uint64)
            self._values = np.empty(0, dtype=dtype)
            self._prev_values = np.empty(0, dtype=dtype)
            return 0

        valid_indices = np.flatnonzero(valid_mask)
        curr_arr = all_curr[valid_indices]
        prev_arr = self._values[valid_indices]
        assert isinstance(prev_arr, np.ndarray)

        keep_mask = _compare_numeric_arrays(
            curr_arr,
            prev_arr,
            mode,
            target_val=parsed_lo,
            range_hi=parsed_hi,
            is_float=self.spec.is_float,
            float_epsilon=self.options.float_epsilon,
        )
        kept_indices = valid_indices[keep_mask]
        self._addresses = self._addresses[kept_indices]
        self._prev_values = prev_arr[keep_mask].copy()
        self._values = curr_arr[keep_mask].copy()
        return int(self._addresses.size)

    def _next_scan_blobs(
        self,
        mode: ScanMode,
        value: Any,
        *,
        cancel_event: threading.Event | None,
        on_progress: ProgressCallback | None,
    ) -> int:
        if cancel_event and cancel_event.is_set():
            return int(self._addresses.size)

        item_len = self._item_byte_len
        if mode == ScanMode.EXACT and value is not None:
            if self.value_type == ValueType.BYTES:
                compiled = compile_aob_pattern(value)
                item_len = compiled.pattern_len
                matcher = lambda b: bool(search_aob_buffer(b, compiled, max_start_offset=1))
            else:
                query = str(value)
                encoding = "utf-8" if self.value_type == ValueType.UTF8 else "utf-16-le"
                item_len = len(query.encode(encoding))
                matcher = lambda b: bool(
                    search_string_buffer(
                        b,
                        query,
                        value_type=self.value_type,
                        case_sensitive=self.options.case_sensitive,
                        max_start_offset=1,
                    )
                )
        elif mode in (ScanMode.CHANGED, ScanMode.UNCHANGED):
            matcher = None
        else:
            raise InvalidPatternError(
                f"Bytes/String next_scan only supports exact, changed, or unchanged (got {mode.value})"
            )

        valid_mask, raw_items, cancelled = self._read_coalesced_values(
            self._addresses,
            item_len,
            cancel_event=cancel_event,
            on_progress=on_progress,
        )
        if cancelled:
            return int(self._addresses.size)
        prev_list = self._values
        assert isinstance(prev_list, list)

        kept_addrs: list[int] = []
        kept_vals: list[bytes] = []
        kept_prev: list[bytes] = []

        for idx, is_valid in enumerate(valid_mask):
            if not is_valid:
                continue
            curr_blob = raw_items[idx]
            if curr_blob is None:
                continue
            prev_blob = prev_list[idx]
            if mode == ScanMode.EXACT and matcher is not None:
                keep = matcher(curr_blob)
            elif mode == ScanMode.CHANGED:
                keep = curr_blob != prev_blob
            else:  # UNCHANGED
                keep = curr_blob == prev_blob
            if keep:
                kept_addrs.append(int(self._addresses[idx]))
                kept_vals.append(curr_blob)
                kept_prev.append(prev_blob)

        self._addresses = np.array(kept_addrs, dtype=np.uint64)
        self._values = kept_vals
        self._prev_values = kept_prev
        self._item_byte_len = item_len
        return int(self._addresses.size)

    def get_results(
        self,
        *,
        limit: int = 1000,
        offset: int = 0,
        refresh_live: bool = False,
    ) -> list[ScanResultItem]:
        """Materialize a window of scan results for display or scripting."""
        if self._snapshot_chunks is not None or self._addresses.size == 0:
            return []

        start = max(0, offset)
        end = min(int(self._addresses.size), start + max(0, limit))
        if start >= end:
            return []

        addr_slice = self._addresses[start:end]
        prev_slice = self._prev_values[start:end]
        val_slice = self._values[start:end]

        live_values: list[Any] | None = None
        if refresh_live:
            live_values = []
            read_len = self._item_byte_len
            for addr in addr_slice:
                try:
                    live_values.append(
                        self.session.read_value(int(addr), self.value_type, length=read_len)
                    )
                except Exception:
                    live_values.append(None)

        modules = self.session.get_modules()
        mod_bases = [m.base_address for m in modules]
        items: list[ScanResultItem] = []
        for i in range(end - start):
            addr = int(addr_slice[i])
            raw_cur = val_slice[i]
            raw_prv = prev_slice[i]

            if self.spec.is_numeric:
                cur_val = raw_cur.item() if hasattr(raw_cur, "item") else raw_cur
                prv_val = raw_prv.item() if hasattr(raw_prv, "item") else raw_prv
            elif self.value_type == ValueType.BYTES:
                cur_val = raw_cur
                prv_val = raw_prv
            else:
                encoding = "utf-8" if self.value_type == ValueType.UTF8 else "utf-16-le"
                cur_val = raw_cur.decode(encoding, errors="replace")
                prv_val = raw_prv.decode(encoding, errors="replace")

            if live_values is not None and live_values[i] is not None:
                cur_val = live_values[i]

            region_label = ""
            m_idx = bisect_right(mod_bases, addr) - 1
            if m_idx >= 0 and modules[m_idx].contains(addr):
                mod = modules[m_idx]
                region_label = f"{mod.name}+0x{addr - mod.base_address:X}"

            items.append(
                ScanResultItem(
                    address=addr,
                    value=cur_val,
                    previous_value=prv_val,
                    value_type=self.value_type,
                    region_label=region_label,
                )
            )
        return items
