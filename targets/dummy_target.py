"""Interactive & scriptable 64-bit dummy target process for BetChe testing and demos."""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import os
import sys
import threading
import time

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
VirtualAlloc = kernel32.VirtualAlloc
VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
VirtualAlloc.restype = ctypes.c_void_p

VirtualFree = kernel32.VirtualFree
VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
VirtualFree.restype = wintypes.BOOL


class PlayerStats(ctypes.Structure):
    _fields_ = [
        ("health", ctypes.c_int32),
        ("max_health", ctypes.c_int32),
        ("mana", ctypes.c_float),
        ("pad0", ctypes.c_uint32),
        ("stamina", ctypes.c_double),
        ("gold", ctypes.c_uint32),
        ("level", ctypes.c_int16),
        ("flags", ctypes.c_uint8),
        ("tiny_signed", ctypes.c_int8),
        ("score", ctypes.c_int64),
        ("u16_counter", ctypes.c_uint16),
        ("pad1", ctypes.c_uint16 * 3),
        ("big_unsigned", ctypes.c_uint64),
        ("name_utf8", ctypes.c_char * 64),
        ("name_utf16", ctypes.c_wchar * 64),
        ("aob_signature", ctypes.c_ubyte * 16),
    ]


class WorldNode(ctypes.Structure):
    _fields_ = [
        ("world_id", ctypes.c_uint32),
        ("pad", ctypes.c_uint32),
        ("player_ptr", ctypes.c_uint64),
    ]


class GameRoot(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint64),
        ("world_ptr", ctypes.c_uint64),
    ]


_DEFAULT_AOB = bytes(
    [0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0x42, 0x99, 0xCA, 0xFE, 0xBA, 0xBE, 0x77, 0x88, 0x99, 0xAA]
)


def _alloc_struct(struct_cls: type[ctypes.Structure]) -> tuple[int, ctypes.Structure]:
    size = ctypes.sizeof(struct_cls)
    ptr = VirtualAlloc(None, max(4096, size), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    if not ptr:
        raise MemoryError("VirtualAlloc failed in dummy target")
    obj = struct_cls.from_address(int(ptr))
    return int(ptr), obj


def _init_player(player: PlayerStats) -> None:
    player.health = 100
    player.max_health = 100
    player.mana = 75.5
    player.stamina = 250.25
    player.gold = 1337
    player.level = 42
    player.flags = 0xA5
    player.tiny_signed = -12
    player.score = -5000000000
    player.u16_counter = 60000
    player.big_unsigned = 0x1122334455667788
    player.name_utf8 = b"BetCheHero_UTF8"
    player.name_utf16 = "BetCheHero_UTF16"
    for i, b in enumerate(_DEFAULT_AOB):
        player.aob_signature[i] = b


class DummyGameState:
    def __init__(self) -> None:
        self.root_addr, self.root = _alloc_struct(GameRoot)
        self.world_addr, self.world = _alloc_struct(WorldNode)
        self.player_addr, self.player = _alloc_struct(PlayerStats)

        self.root.magic = 0x4245544348453031
        self.root.world_ptr = self.world_addr
        self.world.world_id = 1
        self.world.player_ptr = self.player_addr
        _init_player(self.player)

    def reallocate_player(self) -> int:
        new_addr, new_player = _alloc_struct(PlayerStats)
        ctypes.memmove(new_addr, self.player_addr, ctypes.sizeof(PlayerStats))
        old_addr = self.player_addr
        self.player_addr = new_addr
        self.player = new_player
        self.world.player_ptr = new_addr
        VirtualFree(ctypes.c_void_p(old_addr), 0, MEM_RELEASE)
        return new_addr

    def snapshot(self) -> dict[str, object]:
        p = self.player
        return {
            "pid": os.getpid(),
            "root_addr": self.root_addr,
            "world_addr": self.world_addr,
            "player_addr": self.player_addr,
            "offsets": {
                "world_ptr": GameRoot.world_ptr.offset,
                "player_ptr": WorldNode.player_ptr.offset,
                "health": PlayerStats.health.offset,
                "max_health": PlayerStats.max_health.offset,
                "mana": PlayerStats.mana.offset,
                "stamina": PlayerStats.stamina.offset,
                "gold": PlayerStats.gold.offset,
                "level": PlayerStats.level.offset,
                "flags": PlayerStats.flags.offset,
                "tiny_signed": PlayerStats.tiny_signed.offset,
                "score": PlayerStats.score.offset,
                "u16_counter": PlayerStats.u16_counter.offset,
                "big_unsigned": PlayerStats.big_unsigned.offset,
                "name_utf8": PlayerStats.name_utf8.offset,
                "name_utf16": PlayerStats.name_utf16.offset,
                "aob_signature": PlayerStats.aob_signature.offset,
            },
            "values": {
                "health": int(p.health),
                "max_health": int(p.max_health),
                "mana": float(p.mana),
                "stamina": float(p.stamina),
                "gold": int(p.gold),
                "level": int(p.level),
                "flags": int(p.flags),
                "tiny_signed": int(p.tiny_signed),
                "score": int(p.score),
                "u16_counter": int(p.u16_counter),
                "big_unsigned": int(p.big_unsigned),
                "name_utf8": bytes(p.name_utf8).decode("utf-8", errors="replace"),
                "name_utf16": str(p.name_utf16),
                "aob_hex": " ".join(f"{b:02X}" for b in bytes(p.aob_signature)),
            },
        }

    def close(self) -> None:
        for addr in (self.player_addr, self.world_addr, self.root_addr):
            if addr:
                VirtualFree(ctypes.c_void_p(addr), 0, MEM_RELEASE)
        self.player_addr = 0
        self.world_addr = 0
        self.root_addr = 0


def run_headless(state: DummyGameState) -> None:
    print(json.dumps({"event": "ready", **state.snapshot()}), flush=True)
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        cmd = parts[0].lower()
        if cmd == "quit":
            print(json.dumps({"event": "bye"}), flush=True)
            break
        elif cmd == "status":
            print(json.dumps({"event": "status", **state.snapshot()}), flush=True)
        elif cmd == "damage":
            amt = int(parts[1]) if len(parts) > 1 else 15
            state.player.health -= amt
            state.player.mana = float(state.player.mana - 1.5)
            print(json.dumps({"event": "status", **state.snapshot()}), flush=True)
        elif cmd == "heal":
            amt = int(parts[1]) if len(parts) > 1 else 25
            state.player.health += amt
            state.player.mana = float(state.player.mana + 2.0)
            print(json.dumps({"event": "status", **state.snapshot()}), flush=True)
        elif cmd == "tick":
            state.player.gold += 10
            state.player.u16_counter += 1
            state.player.score += 100
            print(json.dumps({"event": "status", **state.snapshot()}), flush=True)
        elif cmd == "set" and len(parts) >= 3:
            field_name = parts[1]
            raw_val = " ".join(parts[2:])
            if field_name in ("mana", "stamina"):
                setattr(state.player, field_name, float(raw_val))
            elif field_name == "name_utf8":
                state.player.name_utf8 = raw_val.encode("utf-8")
            elif field_name == "name_utf16":
                state.player.name_utf16 = raw_val
            else:
                setattr(state.player, field_name, int(raw_val, 0))
            print(json.dumps({"event": "status", **state.snapshot()}), flush=True)
        elif cmd == "reallocate_player":
            new_addr = state.reallocate_player()
            print(json.dumps({"event": "reallocated", "player_addr": new_addr, **state.snapshot()}), flush=True)
        else:
            print(json.dumps({"event": "error", "message": f"Unknown command: {line}"}), flush=True)


def run_interactive(state: DummyGameState, auto_tick: bool) -> None:
    snap = state.snapshot()
    print("=== BetChe Dummy Target (x64) ===")
    print(f"PID: {snap['pid']}")
    print(f"Root Ptr Addr  : 0x{state.root_addr:012X}")
    print(f"World Ptr Addr : 0x{state.world_addr:012X}")
    print(f"Player Addr    : 0x{state.player_addr:012X}")
    print("Commands: [s]tatus, [d]amage 15, [h]eal 25, [g]old +50, [r]eallocate, [q]uit")

    stop_ev = threading.Event()
    if auto_tick:
        def ticker() -> None:
            while not stop_ev.is_set():
                time.sleep(2.0)
                state.player.gold += 1
        threading.Thread(target=ticker, daemon=True).start()

    try:
        while True:
            cmd = input("> ").strip().lower()
            if cmd in ("q", "quit", "exit"):
                break
            elif cmd in ("d", "damage"):
                state.player.health -= 15
                state.player.mana = float(state.player.mana - 2.5)
            elif cmd in ("h", "heal"):
                state.player.health += 25
                state.player.mana = float(state.player.mana + 5.0)
            elif cmd in ("g", "gold"):
                state.player.gold += 50
            elif cmd in ("r", "reallocate"):
                state.reallocate_player()
                print(f"Moved PlayerStats -> 0x{state.player_addr:012X}")
            p = state.player
            print(
                f"HP={p.health}/{p.max_health} (0x{state.player_addr:X}) | "
                f"Mana={p.mana:.2f} | Gold={p.gold} | Level={p.level} | "
                f"Score={p.score} | Name={p.name_utf16}"
            )
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        stop_ev.set()


def main() -> None:
    parser = argparse.ArgumentParser(description="BetChe Dummy Target Process")
    parser.add_argument("--json-ready", action="store_true", help="Run JSON command protocol over stdin/stdout")
    parser.add_argument("--auto-tick", action="store_true", help="Increment gold periodically in interactive mode")
    args = parser.parse_args()

    state = DummyGameState()
    try:
        if args.json_ready:
            run_headless(state)
        else:
            run_interactive(state, auto_tick=args.auto_tick)
    finally:
        state.close()


if __name__ == "__main__":
    main()
