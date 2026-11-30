"""Multi-level pointer chain resolution and parallel pointer scanning."""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
import os
import threading
from typing import Callable, Sequence

import numpy as np

from betche_core.process import ProcessSession
from betche_core.types import (
    MemoryAccessError,
    MemoryRegion,
    ModuleInfo,
    PointerChain,
    PointerResolutionError,
)

ProgressCallback = Callable[[int, int], None]


def resolve_pointer_chain(session: ProcessSession, chain: PointerChain) -> int:
    """Resolve a PointerChain against an open ProcessSession to the target address."""
    if chain.module:
        mod = session.get_module(chain.module)
        if mod is None:
            raise PointerResolutionError(f"Base module {chain.module!r} is not loaded")
        addr = mod.base_address + chain.base_offset
    else:
        if chain.base_address <= 0:
            raise PointerResolutionError("PointerChain has neither module nor valid base_address")
        addr = chain.base_address + chain.base_offset

    for step_idx, off in enumerate(chain.offsets):
        try:
            ptr = session.read_pointer(addr)
        except MemoryAccessError as exc:
            raise PointerResolutionError(
                f"Failed to dereference pointer at hop {step_idx} (0x{addr:X}): {exc}"
            ) from exc
        if ptr == 0:
            raise PointerResolutionError(
                f"Null pointer encountered at hop {step_idx} (address 0x{addr:X})"
            )
        addr = ptr + off
    return addr


def rescan_pointer_chains(
    session: ProcessSession,
    chains: Sequence[PointerChain],
    target_address: int,
) -> list[PointerChain]:
    """Filter candidate PointerChains to those currently resolving to target_address."""
    surviving: list[PointerChain] = []
    for chain in chains:
        try:
            if resolve_pointer_chain(session, chain) == target_address:
                surviving.append(chain)
        except PointerResolutionError:
            continue
    return surviving


def _merge_intervals(regions: Sequence[MemoryRegion]) -> tuple[np.ndarray, np.ndarray]:
    if not regions:
        return np.empty(0, dtype=np.uint64), np.empty(0, dtype=np.uint64)
    sorted_regs = sorted(regions, key=lambda r: r.base_address)
    starts: list[int] = [sorted_regs[0].base_address]
    ends: list[int] = [sorted_regs[0].end_address]
    for r in sorted_regs[1:]:
        if r.base_address <= ends[-1]:
            if r.end_address > ends[-1]:
                ends[-1] = r.end_address
        else:
            starts.append(r.base_address)
            ends.append(r.end_address)
    return np.array(starts, dtype=np.uint64), np.array(ends, dtype=np.uint64)


class PointerScanner:
    """Builds an in-memory pointer map and discovers multi-level pointer chains."""

    def __init__(self, session: ProcessSession) -> None:
        self.session = session

    def scan(
        self,
        target_address: int,
        *,
        max_depth: int = 3,
        max_offset: int = 0x1000,
        alignment: int | None = None,
        max_results: int = 2000,
        only_static_roots: bool = True,
        root_modules: Sequence[str] | None = None,
        custom_roots: Sequence[int] | None = None,
        allow_negative_offsets: bool = False,
        max_negative_offset: int = 0x100,
        max_visited_nodes: int = 50_000,
        cancel_event: threading.Event | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> list[PointerChain]:
        """Scan process memory for pointer chains reaching target_address."""
        if target_address <= 0:
            return []
        if max_depth < 1:
            raise ValueError("max_depth must be >= 1")

        ptr_size = self.session.pointer_size
        ptr_dtype = np.dtype("<u8" if ptr_size == 8 else "<u4")
        step = alignment if (alignment is not None and alignment >= 1) else ptr_size
        if step > ptr_size:
            step = ptr_size

        readable_regions = [
            r for r in self.session.query_regions(readable_only=True) if r.region_size >= ptr_size
        ]
        if not readable_regions:
            return []

        merged_starts, merged_ends = _merge_intervals(readable_regions)
        modules = self.session.get_modules()
        root_mod_filter = {m.lower() for m in root_modules} if root_modules else None
        custom_root_set = set(custom_roots or ())

        # Step 1: Collect candidate (source_address, pointed_value) edges across readable memory.
        chunks: list[tuple[int, int]] = []
        chunk_size = 4 * 1024 * 1024
        for r in readable_regions:
            off = 0
            while off < r.region_size:
                clen = min(chunk_size, r.region_size - off)
                chunks.append((r.base_address + off, clen))
                off += clen

        total_bytes = sum(c[1] for c in chunks)
        done_bytes = 0
        lock = threading.Lock()
        min_ptr_val = 0x10000
        max_ptr_val = int(merged_ends[-1]) if merged_ends.size > 0 else 0

        def extract_worker(chunk: tuple[int, int]) -> tuple[np.ndarray, np.ndarray]:
            nonlocal done_bytes
            base, length = chunk
            if cancel_event and cancel_event.is_set():
                return np.empty(0, dtype=np.uint64), np.empty(0, dtype=np.uint64)
            buf = self.session.try_read_buffer(base, length)
            with lock:
                done_bytes += length
                if on_progress:
                    on_progress(done_bytes, total_bytes)
            if buf is None or len(buf) < ptr_size:
                return np.empty(0, dtype=np.uint64), np.empty(0, dtype=np.uint64)

            mv = memoryview(buf)
            src_parts: list[np.ndarray] = []
            val_parts: list[np.ndarray] = []
            for align_off in range(0, ptr_size, step):
                count = (len(buf) - align_off) // ptr_size
                if count <= 0:
                    continue
                end = align_off + count * ptr_size
                raw_vals = np.frombuffer(mv[align_off:end], dtype=ptr_dtype)
                vals_u64 = raw_vals.astype(np.uint64, copy=False)
                range_mask = (vals_u64 >= min_ptr_val) & (vals_u64 < max_ptr_val)
                cand_idx = np.flatnonzero(range_mask)
                if cand_idx.size == 0:
                    continue
                cand_vals = vals_u64[cand_idx]
                reg_idx = np.searchsorted(merged_starts, cand_vals, side="right") - 1
                in_region = (reg_idx >= 0) & (cand_vals < merged_ends[np.maximum(reg_idx, 0)])
                valid_idx = cand_idx[in_region]
                if valid_idx.size > 0:
                    src_parts.append((base + align_off) + valid_idx.astype(np.uint64) * ptr_size)
                    val_parts.append(vals_u64[valid_idx].copy())

            if not src_parts:
                return np.empty(0, dtype=np.uint64), np.empty(0, dtype=np.uint64)
            if len(src_parts) == 1:
                return src_parts[0], val_parts[0]
            return np.concatenate(src_parts), np.concatenate(val_parts)

        src_chunks: list[np.ndarray] = []
        val_chunks: list[np.ndarray] = []
        workers = min(max(2, os.cpu_count() or 4), max(1, len(chunks)), 16)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for s_arr, v_arr in pool.map(extract_worker, chunks):
                if s_arr.size > 0:
                    src_chunks.append(s_arr)
                    val_chunks.append(v_arr)

        if (cancel_event and cancel_event.is_set()) or not src_chunks:
            return []

        all_srcs = np.concatenate(src_chunks)
        all_vals = np.concatenate(val_chunks)
        sort_order = np.argsort(all_vals, kind="mergesort")
        sorted_vals = all_vals[sort_order]
        sorted_srcs = all_srcs[sort_order]

        def find_root(addr: int) -> tuple[bool, ModuleInfo | None]:
            if addr in custom_root_set:
                return True, None
            for mod in modules:
                if mod.contains(addr):
                    if root_mod_filter is not None and mod.name.lower() not in root_mod_filter:
                        return False, None
                    return True, mod
            return False, None

        # Step 2: Breadth-first backward search from target_address up to max_depth.
        results: list[PointerChain] = []
        seen_chains: set[tuple[str | None, int, tuple[int, ...]]] = set()
        visited_states: set[tuple[int, int]] = {(target_address, 0)}
        queue: deque[tuple[int, tuple[int, ...], int]] = deque([(target_address, (), 0)])
        neg_span = max_negative_offset if allow_negative_offsets else 0

        while queue and len(results) < max_results:
            if cancel_event and cancel_event.is_set():
                break
            curr_target, suffix_offsets, depth = queue.popleft()
            if depth >= max_depth:
                continue

            lo = max(0, curr_target - max_offset)
            hi = curr_target + neg_span
            left = int(np.searchsorted(sorted_vals, lo, side="left"))
            right = int(np.searchsorted(sorted_vals, hi, side="right"))

            for i in range(left, right):
                if len(results) >= max_results:
                    break
                ptr_val = int(sorted_vals[i])
                src_addr = int(sorted_srcs[i])
                offset = curr_target - ptr_val
                chain_offsets = (offset,) + suffix_offsets

                is_root, mod = find_root(src_addr)
                if is_root:
                    if mod is not None:
                        key = (mod.name, src_addr - mod.base_address, chain_offsets)
                        if key not in seen_chains:
                            seen_chains.add(key)
                            results.append(
                                PointerChain(
                                    base_address=0,
                                    module=mod.name,
                                    base_offset=src_addr - mod.base_address,
                                    offsets=chain_offsets,
                                )
                            )
                    else:
                        key = (None, src_addr, chain_offsets)
                        if key not in seen_chains:
                            seen_chains.add(key)
                            results.append(
                                PointerChain(
                                    base_address=src_addr,
                                    module=None,
                                    base_offset=0,
                                    offsets=chain_offsets,
                                )
                            )
                elif not only_static_roots and depth + 1 == max_depth:
                    key = (None, src_addr, chain_offsets)
                    if key not in seen_chains:
                        seen_chains.add(key)
                        results.append(
                            PointerChain(
                                base_address=src_addr,
                                module=None,
                                base_offset=0,
                                offsets=chain_offsets,
                            )
                        )

                next_state = (src_addr, depth + 1)
                if (
                    depth + 1 < max_depth
                    and next_state not in visited_states
                    and len(visited_states) < max_visited_nodes
                ):
                    visited_states.add(next_state)
                    queue.append((src_addr, chain_offsets, depth + 1))

        results.sort(key=lambda c: (len(c.offsets), sum(abs(o) for o in c.offsets), c.module or "", c.base_offset))
        return results
