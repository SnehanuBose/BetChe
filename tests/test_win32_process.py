"""Tests for Win32 process enumeration, safe handle lifecycle, memory I/O, and PE exports."""

from __future__ import annotations

import os
import pytest

from betche_core import (
    MemoryAccessError,
    ProcessAttachError,
    ProcessNotAttachedError,
    ProcessSession,
    SymbolResolutionError,
    ValueType,
    enumerate_processes,
)


def test_enumerate_processes_includes_self_and_target(python_target):
    procs = enumerate_processes(enrich=True)
    pids = {p.pid for p in procs}
    assert os.getpid() in pids
    assert python_target.pid in pids

    target_info = next(p for p in procs if p.pid == python_target.pid)
    assert "python" in target_info.name.lower()
    assert target_info.is_64bit is True
    assert target_info.arch_label == "x64"


def test_attach_invalid_pid_raises():
    with pytest.raises(ProcessAttachError):
        ProcessSession.open(0)
    with pytest.raises(ProcessAttachError):
        ProcessSession.open(999_999_999)


def test_context_manager_closes_handle_cleanly(python_target):
    with ProcessSession.open(python_target.pid) as session:
        assert session.is_open
        assert session.is_alive()
        assert session.can_write
        assert session.is_64bit is True
        assert session.pointer_size == 8
    assert not session.is_open
    with pytest.raises(ProcessNotAttachedError):
        _ = session.handle


def test_query_regions_and_typed_read_write(python_target):
    info = python_target.ready_info
    player_addr = int(info["player_addr"])
    offs = info["offsets"]

    with ProcessSession.open(python_target.pid) as session:
        regions = session.query_regions(readable_only=True, writable_only=True)
        assert any(r.base_address <= player_addr < r.end_address for r in regions)

        assert session.read_value(player_addr + offs["health"], ValueType.INT32) == 100
        assert session.read_value(player_addr + offs["gold"], ValueType.UINT32) == 1337
        assert session.read_value(player_addr + offs["level"], ValueType.INT16) == 42
        assert session.read_value(player_addr + offs["flags"], ValueType.UINT8) == 0xA5
        assert session.read_value(player_addr + offs["tiny_signed"], ValueType.INT8) == -12
        assert session.read_value(player_addr + offs["score"], ValueType.INT64) == -5000000000
        assert session.read_value(player_addr + offs["u16_counter"], ValueType.UINT16) == 60000
        assert session.read_value(player_addr + offs["big_unsigned"], ValueType.UINT64) == 0x1122334455667788
        assert abs(session.read_value(player_addr + offs["mana"], ValueType.FLOAT32) - 75.5) < 1e-4
        assert abs(session.read_value(player_addr + offs["stamina"], ValueType.FLOAT64) - 250.25) < 1e-6
        assert session.read_value(player_addr + offs["name_utf8"], ValueType.UTF8) == "BetCheHero_UTF8"
        assert session.read_value(player_addr + offs["name_utf16"], ValueType.UTF16) == "BetCheHero_UTF16"

        # Mutate via WriteProcessMemory and verify inside target process
        session.write_value(player_addr + offs["health"], ValueType.INT32, 777)
        session.write_value(player_addr + offs["mana"], ValueType.FLOAT32, 123.25)
        session.write_value(player_addr + offs["name_utf16"], ValueType.UTF16, "PatchedHero", null_terminate=True)

        status = python_target.status()
        assert status["values"]["health"] == 777
        assert abs(status["values"]["mana"] - 123.25) < 1e-4
        assert status["values"]["name_utf16"] == "PatchedHero"


def test_read_only_session_blocks_writes(python_target):
    player_addr = int(python_target.ready_info["player_addr"])
    with ProcessSession.open(python_target.pid, read_only=True) as session:
        assert not session.can_write
        with pytest.raises(MemoryAccessError):
            session.write_value(player_addr, ValueType.INT32, 999)


def test_modules_and_pe_exports(python_target):
    with ProcessSession.open(python_target.pid) as session:
        mods = session.get_modules()
        names = {m.name.lower() for m in mods}
        assert "kernel32.dll" in names

        exports = session.get_module_exports("kernel32.dll")
        exp_names = {e.name for e in exports}
        assert "GetCurrentProcessId" in exp_names
        assert "VirtualAlloc" in exp_names

        addr = session.resolve_symbol("kernel32.dll!GetCurrentProcessId")
        k32 = session.get_module("kernel32.dll")
        assert k32 is not None
        assert k32.contains(addr)
        assert session.resolve_symbol("kernel32.dll!GetCurrentProcessId+0x4") == addr + 4

        with pytest.raises(SymbolResolutionError):
            session.resolve_symbol("nonexistent_mod_xyz.dll!Foo")
