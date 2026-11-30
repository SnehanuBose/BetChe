"""Tests for parallel MemoryScanner, ScanSession modes, AoB wildcards, and alignment."""

from __future__ import annotations

import struct

from betche_core import (
    MemoryScanner,
    ProcessSession,
    ScanMode,
    ScanOptions,
    ScanSession,
    ValueType,
    compile_aob_pattern,
)
from betche_core.scanner import search_aob_buffer, search_string_buffer


def test_aob_pattern_compilation_and_wildcards():
    buf = b"\x00\x48\x8b\x12\x34\x90\x4f\x8a\x01"
    # Byte wildcard ?? and ?
    pat1 = compile_aob_pattern("48 8B ? ?? 90")
    assert search_aob_buffer(buf, pat1) == [1]

    # Nibble wildcards on every byte
    pat2 = compile_aob_pattern("4? 8?")
    assert search_aob_buffer(buf, pat2) == [1, 6]

    # Compact string without spaces
    pat3 = compile_aob_pattern("488B????90")
    assert search_aob_buffer(buf, pat3) == [1]

    # Alignment constraint
    assert search_aob_buffer(buf, pat2, alignment=2) == [6]


def test_string_buffer_search_case_options():
    buf = b"xxBetCheHero_UTF8yyBetchehero_utf8zz"
    assert search_string_buffer(buf, "BetCheHero_UTF8", value_type=ValueType.UTF8, case_sensitive=True) == [2]
    assert search_string_buffer(buf, "BetCheHero_UTF8", value_type=ValueType.UTF8, case_sensitive=False) == [2, 19]

    u16_buf = ("--AlphaBeta--" + "alphabeta").encode("utf-16-le")
    hits = search_string_buffer(u16_buf, "AlphaBeta", value_type=ValueType.UTF16, case_sensitive=False)
    assert len(hits) == 2


def test_scan_exact_and_iterative_filtering(python_target):
    info = python_target.ready_info
    player_addr = int(info["player_addr"])
    health_addr = player_addr + info["offsets"]["health"]
    opts = ScanOptions(
        start_address=player_addr,
        end_address=player_addr + 4096,
        writable_only=True,
    )

    with ProcessSession.open(python_target.pid) as session:
        scan = ScanSession(session, ValueType.INT32, options=opts)
        count1 = scan.first_scan(100, mode=ScanMode.EXACT)
        assert count1 >= 2  # health and max_health are both 100
        assert health_addr in scan.addresses.tolist()

        python_target.command("damage 25")
        count2 = scan.next_scan(75, mode=ScanMode.EXACT)
        assert count2 == 1
        assert int(scan.addresses[0]) == health_addr

        python_target.command("heal 10")
        assert scan.next_scan(mode=ScanMode.INCREASED) == 1
        python_target.command("damage 5")
        assert scan.next_scan(mode=ScanMode.DECREASED) == 1
        assert scan.next_scan(mode=ScanMode.UNCHANGED) == 1
        python_target.command("damage 1")
        assert scan.next_scan(mode=ScanMode.CHANGED) == 1

        results = scan.get_results(limit=10)
        assert len(results) == 1
        assert results[0].address == health_addr
        assert results[0].value == 79


def test_scan_unknown_initial_and_range_and_all_numeric_types(python_target):
    info = python_target.ready_info
    player_addr = int(info["player_addr"])
    offs = info["offsets"]
    opts = ScanOptions(start_address=player_addr, end_address=player_addr + 4096)

    with ProcessSession.open(python_target.pid) as session:
        # Unknown initial -> decreased -> unchanged -> range
        u_scan = ScanSession(session, ValueType.INT32, options=opts)
        approx_total = u_scan.first_scan(mode=ScanMode.UNKNOWN)
        assert approx_total > 0
        assert u_scan.is_unknown_snapshot

        python_target.command("damage 20")
        assert u_scan.next_scan(mode=ScanMode.DECREASED) >= 1
        assert not u_scan.is_unknown_snapshot
        health_addr = player_addr + offs["health"]
        assert health_addr in u_scan.addresses.tolist()

        assert u_scan.next_scan(75, max_value=85, mode=ScanMode.RANGE) == 1
        assert int(u_scan.addresses[0]) == health_addr

        # Verify each numeric type finds its exact target address
        type_expectations = [
            (ValueType.INT8, -12, offs["tiny_signed"]),
            (ValueType.UINT8, 0xA5, offs["flags"]),
            (ValueType.INT16, 42, offs["level"]),
            (ValueType.UINT16, 60000, offs["u16_counter"]),
            (ValueType.UINT32, 1337, offs["gold"]),
            (ValueType.INT64, -5000000000, offs["score"]),
            (ValueType.UINT64, 0x1122334455667788, offs["big_unsigned"]),
            (ValueType.FLOAT64, 250.25, offs["stamina"]),
        ]
        for vtype, val, off in type_expectations:
            s = ScanSession(session, vtype, options=ScanOptions(start_address=player_addr, end_address=player_addr + 4096, alignment=1))
            assert s.first_scan(val, mode=ScanMode.EXACT) >= 1
            assert (player_addr + off) in s.addresses.tolist(), f"Missing {vtype} match"

        # Float32 range scan (after damage 20, mana became 74.0)
        f32_scan = ScanSession(session, ValueType.FLOAT32, options=opts)
        assert f32_scan.first_scan(73.0, max_value=75.0, mode=ScanMode.RANGE) >= 1
        assert (player_addr + offs["mana"]) in f32_scan.addresses.tolist()


def test_scan_aob_and_strings_live_process(python_target):
    info = python_target.ready_info
    player_addr = int(info["player_addr"])
    offs = info["offsets"]
    opts = ScanOptions(start_address=player_addr, end_address=player_addr + 4096)

    with ProcessSession.open(python_target.pid) as session:
        scanner = MemoryScanner(session)
        aob_hits = scanner.scan_aob("DE AD ?? EF 1? 37 42 99", options=opts)
        assert (player_addr + offs["aob_signature"]) in aob_hits

        s8 = ScanSession(session, ValueType.UTF8, options=opts)
        assert s8.first_scan("BetCheHero_UTF8") >= 1
        assert (player_addr + offs["name_utf8"]) in s8.addresses.tolist()

        s16 = ScanSession(
            session,
            ValueType.UTF16,
            options=ScanOptions(start_address=player_addr, end_address=player_addr + 4096, case_sensitive=False),
        )
        assert s16.first_scan("betchehero_utf16") >= 1
        assert (player_addr + offs["name_utf16"]) in s16.addresses.tolist()


def test_alignment_toggle_on_unaligned_data(python_target):
    info = python_target.ready_info
    player_addr = int(info["player_addr"])
    # Write a 4-byte marker at offset +3 (unaligned) inside the 64-byte UTF-8 scratch buffer
    unaligned_addr = player_addr + info["offsets"]["name_utf8"] + 1
    marker = 0x5A4B3C2D

    with ProcessSession.open(python_target.pid) as session:
        session.write_bytes(unaligned_addr, struct.pack("<I", marker))
        region_opts_aligned = ScanOptions(
            start_address=player_addr, end_address=player_addr + 4096, alignment=4
        )
        region_opts_unaligned = ScanOptions(
            start_address=player_addr, end_address=player_addr + 4096, alignment=1
        )

        s_aligned = ScanSession(session, ValueType.UINT32, options=region_opts_aligned)
        s_aligned.first_scan(marker)
        assert unaligned_addr not in s_aligned.addresses.tolist()

        s_unaligned = ScanSession(session, ValueType.UINT32, options=region_opts_unaligned)
        s_unaligned.first_scan(marker)
        assert unaligned_addr in s_unaligned.addresses.tolist()


def test_coalesced_numeric_multi_span_and_cancellation(python_target):
    """Verify vectorized coalesced next_scan across multiple spans and clean cancel handling."""
    import threading
    from betche_core.scanner import _coalesce_address_spans
    import numpy as np

    # Verify span splitting across gaps > 4096 and spans > 65536
    addrs = np.array([0x1000, 0x1004, 0x3000, 0x3004, 0x20000, 0x20004], dtype=np.uint64)
    spans = _coalesce_address_spans(addrs, 4)
    assert len(spans) == 3
    assert spans[0] == (0, 2, 0x1000, 8)
    assert spans[1] == (2, 4, 0x3000, 8)
    assert spans[2] == (4, 6, 0x20000, 8)

    info = python_target.ready_info
    player_addr = int(info["player_addr"])
    with ProcessSession.open(python_target.pid) as session:
        # Cancel immediately -> resets cleanly and preserves Next-Scan invariants
        cancel_ev = threading.Event()
        cancel_ev.set()
        scan = ScanSession(
            session,
            ValueType.INT32,
            options=ScanOptions(start_address=player_addr, end_address=player_addr + 4096),
        )
        assert scan.first_scan(100, cancel_event=cancel_ev) == 0
        assert not scan.has_scanned

        # Run normal scan then cancel during next_scan -> keeps existing results
        assert scan.first_scan(100) >= 2
        prev_count = scan.result_count
        assert scan.next_scan(75, cancel_event=cancel_ev) == prev_count
