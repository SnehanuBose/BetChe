"""End-to-end integration test exercising the complete BetChe workflow."""

from __future__ import annotations

import time

from betche_core import (
    Disassembler,
    FreezeManager,
    PointerScanner,
    ProcessSession,
    ScanMode,
    ScanOptions,
    ScanSession,
    ScriptingEngine,
    ValueType,
    Watchlist,
    resolve_pointer_chain,
)


def test_end_to_end_attach_scan_filter_pointer_freeze_write(python_target, tmp_path):
    info = python_target.ready_info
    root_addr = int(info["root_addr"])
    offs = info["offsets"]
    root_world_slot = root_addr + offs["world_ptr"]
    expected_player = int(info["player_addr"])

    with ProcessSession.open(python_target.pid) as session:
        # 1. Scan constrained to target's private data page + nearby heap (simulating narrow scan)
        opts = ScanOptions(start_address=expected_player, end_address=expected_player + 4096)
        scan = ScanSession(session, ValueType.INT32, options=opts)
        assert scan.first_scan(100, mode=ScanMode.EXACT) >= 2

        # 2. Trigger state change in target & filter
        python_target.command("damage 30")
        assert scan.next_scan(70, mode=ScanMode.EXACT) == 1
        health_addr = int(scan.addresses[0])
        assert health_addr == expected_player + offs["health"]

        # 3. Discover pointer chain to discovered health address
        ps = PointerScanner(session)
        chains = ps.scan(
            health_addr,
            max_depth=3,
            max_offset=0x100,
            custom_roots=[root_world_slot],
        )
        chain = next(c for c in chains if c.base_address == root_world_slot)

        # 4. Watch pointer chain, freeze value, and survive player struct reallocation
        wl = Watchlist()
        entry = wl.add_pointer(chain, ValueType.INT32, label="Player HP", frozen=True, freeze_value=999)
        fm = FreezeManager(wl, interval_s=0.02)
        fm.attach(session)
        fm.start()
        try:
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if python_target.status()["values"]["health"] == 999:
                    break
                time.sleep(0.03)
            assert python_target.status()["values"]["health"] == 999

            # Move player struct to a new allocation while freezer is active
            realloc = python_target.command("reallocate_player")
            assert int(realloc["player_addr"]) != expected_player
            assert resolve_pointer_chain(session, chain) == int(realloc["player_addr"]) + offs["health"]

            # Apply damage after reallocation; freezer writes 999 back at the NEW address
            python_target.command("damage 100")
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if python_target.status()["values"]["health"] == 999:
                    break
                time.sleep(0.03)
            assert python_target.status()["values"]["health"] == 999
        finally:
            fm.stop()

        # 5. Save and reload address table JSON, write via scripting console
        table_file = tmp_path / "e2e_table.json"
        wl.save_json(table_file, target_process="dummy_target.py")
        wl2 = Watchlist()
        _, loaded = wl2.load_json(table_file)
        assert len(loaded) == 1

        engine = ScriptingEngine(session=session, watchlist=wl2, freeze_manager=fm)
        wl2.write_entry_value(session, loaded[0].entry_id, 555)
        assert python_target.status()["values"]["health"] == 555

        # 6. Disassemble a loaded system export cleanly
        disasm = Disassembler(session)
        insns = disasm.disassemble("kernel32.dll!GetTickCount64", max_instructions=5)
        assert len(insns) > 0
        assert entry.label == "Player HP"


def test_full_process_unrestricted_scan_and_filter(python_target):
    """Verify default unrestricted ScanOptions() finds and narrows target health fast."""
    info = python_target.ready_info
    expected_health_addr = int(info["player_addr"]) + info["offsets"]["health"]

    with ProcessSession.open(python_target.pid) as session:
        scan = ScanSession(session, ValueType.INT32)  # full default ScanOptions
        initial_hits = scan.first_scan(100, mode=ScanMode.EXACT)
        assert initial_hits >= 2
        assert expected_health_addr in scan.addresses.tolist()

        python_target.command("damage 37")
        filtered_hits = scan.next_scan(63, mode=ScanMode.EXACT)
        assert filtered_hits >= 1
        assert expected_health_addr in scan.addresses.tolist()

        python_target.command("heal 14")
        final_hits = scan.next_scan(77, mode=ScanMode.EXACT)
        assert final_hits == 1
        assert int(scan.addresses[0]) == expected_health_addr

