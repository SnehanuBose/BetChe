"""Tests for Capstone x86/x64 disassembly, Watchlist/FreezeManager, and ScriptingEngine."""

from __future__ import annotations

import time

from betche_core import (
    Disassembler,
    FreezeManager,
    PointerChain,
    ProcessSession,
    ScriptingEngine,
    ValueType,
    Watchlist,
    format_hex_dump,
)


def test_disassemble_x64_export_and_hex_dump(python_target):
    with ProcessSession.open(python_target.pid) as session:
        disasm = Disassembler(session)
        insns = disasm.disassemble("kernel32.dll!GetCurrentProcessId", byte_count=64, max_instructions=8)
        assert len(insns) > 0
        assert insns[0].symbol.endswith("!GetCurrentProcessId")
        assert all(i.mnemonic and i.raw_bytes for i in insns)

        raw = session.read_bytes(insns[0].address, 32)
        dump = format_hex_dump(raw, insns[0].address)
        assert f"0x{insns[0].address:012X}" in dump


def test_disassemble_x86_native_export(native_target):
    ctrl, exe_path = native_target
    with ProcessSession.open(ctrl.pid) as session:
        disasm = Disassembler(session)
        exports = session.get_module_exports(exe_path.name)
        dmg = next(e for e in exports if "DamagePlayer" in e.name)
        insns = disasm.disassemble(dmg.address, byte_count=64, max_instructions=10)
        assert len(insns) >= 2
        assert "DamagePlayer" in insns[0].symbol


def test_watchlist_json_roundtrip_and_freeze(python_target, tmp_path):
    info = python_target.ready_info
    root_addr = int(info["root_addr"])
    offs = info["offsets"]
    health_addr = int(info["player_addr"]) + offs["health"]
    chain = PointerChain(
        base_address=root_addr,
        base_offset=offs["world_ptr"],
        offsets=(offs["player_ptr"], offs["health"]),
    )

    wl = Watchlist()
    e_direct = wl.add_address(health_addr, ValueType.INT32, label="HP Direct")
    e_ptr = wl.add_pointer(chain, ValueType.INT32, label="HP Pointer", frozen=True, freeze_value=250)

    json_path = tmp_path / "table.betche.json"
    wl.save_json(json_path, target_process="dummy_target.py")

    wl2 = Watchlist()
    target_name, loaded = wl2.load_json(json_path)
    assert target_name == "dummy_target.py"
    assert len(loaded) == 2
    assert loaded[1].pointer_chain == chain
    assert loaded[1].frozen is True
    assert loaded[1].freeze_value == 250

    with ProcessSession.open(python_target.pid) as session:
        wl2.refresh_all(session)
        assert wl2.get(e_direct.entry_id) is not None
        assert wl2.get(e_ptr.entry_id) is not None
        assert loaded[0].last_value == 100
        assert loaded[1].last_value == 100

        fm = FreezeManager(wl2, interval_s=0.02)
        fm.attach(session)
        assert fm.tick_once() == 1
        assert python_target.status()["values"]["health"] == 250

        # Start live background freezer and try damaging target
        fm.start()
        try:
            python_target.command("damage 50")
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if python_target.status()["values"]["health"] == 250:
                    break
                time.sleep(0.03)
            assert python_target.status()["values"]["health"] == 250
        finally:
            fm.stop()


def test_scripting_engine_automation(python_target):
    info = python_target.ready_info
    player_addr = int(info["player_addr"])
    health_addr = player_addr + info["offsets"]["health"]

    with ProcessSession.open(python_target.pid) as session:
        wl = Watchlist()
        fm = FreezeManager(wl)
        fm.attach(session)
        engine = ScriptingEngine(session=session, watchlist=wl, freeze_manager=fm)

        res1 = engine.run(
            f"""
from betche_core import ScanOptions, ScanSession, ValueType
opts = ScanOptions(start_address={player_addr}, end_address={player_addr + 4096})
s = ScanSession(session, ValueType.INT32, options=opts)
hits = s.first_scan(100)
print("hits:", hits)
hits
"""
        )
        assert res1.success
        assert res1.result >= 2
        assert "hits:" in res1.stdout

        res2 = engine.run(
            f"""
write({health_addr}, 888, "int32")
w = watch({health_addr}, "int32", "ScriptHP", freeze=True, freeze_value=888)
read({health_addr}, "int32")
"""
        )
        assert res2.success
        assert res2.result == 888
        assert len(wl) == 1
        assert python_target.status()["values"]["health"] == 888

        res_err = engine.run("1 / 0")
        assert not res_err.success
        assert "ZeroDivisionError" in (res_err.error or "")
