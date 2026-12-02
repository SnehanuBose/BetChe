"""Tests for PointerChain resolution and multi-level PointerScanner discovery."""

from __future__ import annotations

from betche_core import (
    PointerChain,
    PointerResolutionError,
    PointerScanner,
    ProcessSession,
    ValueType,
    rescan_pointer_chains,
    resolve_pointer_chain,
)
import pytest


def test_pointer_chain_resolution_survives_reallocation(python_target):
    info = python_target.ready_info
    root_addr = int(info["root_addr"])
    offs = info["offsets"]
    chain = PointerChain(
        base_address=root_addr,
        base_offset=offs["world_ptr"],
        offsets=(offs["player_ptr"], offs["health"]),
    )

    with ProcessSession.open(python_target.pid) as session:
        resolved_before = resolve_pointer_chain(session, chain)
        assert resolved_before == int(info["player_addr"]) + offs["health"]
        assert session.read_value(resolved_before, ValueType.INT32) == 100

        # Reallocate PlayerStats in the dummy target; pointer chain must follow it!
        realloc = python_target.command("reallocate_player")
        new_player_addr = int(realloc["player_addr"])
        assert new_player_addr != int(info["player_addr"])

        resolved_after = resolve_pointer_chain(session, chain)
        assert resolved_after == new_player_addr + offs["health"]
        session.write_value(resolved_after, ValueType.INT32, 432)
        assert python_target.status()["values"]["health"] == 432


def test_pointer_chain_null_pointer_raises(python_target):
    info = python_target.ready_info
    world_addr = int(info["world_addr"])
    offs = info["offsets"]
    chain = PointerChain(
        base_address=int(info["root_addr"]),
        base_offset=offs["world_ptr"],
        offsets=(offs["player_ptr"], offs["health"]),
    )
    with ProcessSession.open(python_target.pid) as session:
        session.write_value(world_addr + offs["player_ptr"], ValueType.UINT64, 0)
        with pytest.raises(PointerResolutionError):
            resolve_pointer_chain(session, chain)


def test_pointer_chain_serialization_roundtrip():
    chain = PointerChain(module="game.exe", base_offset=0x1A2B0, offsets=(0x18, 0x30, -0x4))
    rebuilt = PointerChain.from_dict(chain.to_dict())
    assert rebuilt == chain
    assert '"game.exe"+0x1A2B0' in rebuilt.format()
    assert "-0x4" in rebuilt.format()


def test_pointer_scanner_finds_multilevel_chain_custom_root(python_target):
    info = python_target.ready_info
    root_addr = int(info["root_addr"])
    offs = info["offsets"]
    root_world_slot = root_addr + offs["world_ptr"]
    target_gold_addr = int(info["player_addr"]) + offs["gold"]

    with ProcessSession.open(python_target.pid) as session:
        ps = PointerScanner(session)
        chains = ps.scan(
            target_gold_addr,
            max_depth=3,
            max_offset=0x200,
            custom_roots=[root_world_slot],
            max_results=50,
        )
        assert any(
            c.base_address == root_world_slot
            and resolve_pointer_chain(session, c) == target_gold_addr
            for c in chains
        )


def test_native_pe_static_root_pointer_scan_and_exports(native_target):
    ctrl, exe_path = native_target
    info = ctrl.ready_info
    player_addr = int(info["player_addr"])

    with ProcessSession.open(ctrl.pid) as session:
        expected_ptr_size = int(info.get("ptr_size", 4))
        assert session.pointer_size == expected_ptr_size
        assert session.is_64bit is (expected_ptr_size == 8)

        # Verify PE exports on native target
        exports = session.get_module_exports(exe_path.name)
        export_names = {e.name for e in exports}
        assert any("DamagePlayer" in n for n in export_names)
        assert any("GetDummyVersion" in n for n in export_names)

        # Discover static .data PE module root automatically (no custom_roots!)
        ps = PointerScanner(session)
        chains = ps.scan(
            player_addr,  # health is at offset 0 of PlayerStats
            max_depth=3,
            max_offset=0x100,
            only_static_roots=True,
            root_modules=[exe_path.name],
            max_results=500,
        )
        assert chains, f"Expected static PE chains in {exe_path.name}"
        assert all(resolve_pointer_chain(session, c) == player_addr for c in chains)

        # Move PlayerStats and rescan to filter out coincidental pointers and isolate true chain!
        realloc = ctrl.command("reallocate_player")
        new_player_addr = int(realloc["player_addr"])
        assert new_player_addr != player_addr

        surviving = rescan_pointer_chains(session, chains, new_player_addr)
        assert surviving, f"Expected surviving chain among {chains}"
        assert resolve_pointer_chain(session, surviving[0]) == new_player_addr
        assert any(c.offsets == (0x08, 0x08, 0x00) for c in surviving)
