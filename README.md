# BetChe

**BetChe** is a modular Windows memory inspection, debugging, and reverse-engineering suite built for legitimate single-player/offline debugging, game development, QA testing, and educational use.

It uses only standard documented user-mode Win32 APIs (`OpenProcess`, `VirtualQueryEx`, `ReadProcessMemory`, `WriteProcessMemory`, `CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `IsWow64Process2` / `IsWow64Process`)—with **no kernel drivers**, **no anti-cheat bypasses**, and **no code/DLL injection**.

---

## Architecture

```text
BetChe/
├── .github/workflows/release.yml   # Automated Windows CI build & GitHub Release
├── .gitignore                      # Python, venv, cache, and native build ignores
├── packaging/
│   └── BetChe.iss                  # Inno Setup 6 Windows installer script
├── pyproject.toml                  # Package metadata & entry point (`betche`)
├── requirements.txt                # Pip dependency specification (core, UI, tests)
├── scripts/
│   └── build_release.ps1           # Builds .exe, portable .zip, and Setup installer
├── src/
│   ├── betche_core/                # Reusable headless Python SDK
│   │   ├── win32.py                # 64-bit-safe ctypes Win32 bindings
│   │   ├── types.py                # ValueType, ScanMode, dataclasses, value codecs
│   │   ├── process.py              # Process enum, safe handle lifecycle, PE exports
│   │   ├── scanner.py              # Parallel NumPy scanner, AoB wildcards, UTF-8/16
│   │   ├── pointer.py              # PointerChain resolver, PointerScanner & rescan
│   │   ├── disasm.py               # Capstone x86/x64 disassembler & hex dump
│   │   ├── watchlist.py            # Address table, JSON persistence, FreezeManager
│   │   └── scripting.py            # Embedded Python REPL / automation engine
│   └── betche_ui/                  # Dark-mode PySide6 desktop application
│       ├── app.py                  # GUI bootstrap (`python -m betche_ui`)
│       ├── main_window.py          # Main workspace & cross-panel navigation
│       ├── models.py               # Virtualized scan & editable watchlist models
│       ├── theme.py                # Dark Fusion palette & QSS styling
│       └── widgets/
│           ├── process_dialog.py   # Live-filtered process picker (PID/name/path/arch)
│           ├── scan_panel.py       # Async scanner controls & results table
│           ├── watchlist_panel.py  # Freeze toggle, inline edits, JSON save/load
│           ├── pointer_panel.py    # Multi-level pointer scan & rescan view
│           ├── inspector_panel.py  # Modules/exports browser, disassembly & hex dump
│           └── script_console.py   # Built-in Python console with starter templates
├── targets/
│   ├── dummy_target.py             # Interactive & JSON-scriptable x64 target
│   └── dummy_target.c              # Native C target with PE exports & .data pointers
└── tests/                          # Unit, E2E integration, native PE, and UI tests
```

---

## Key Features

### 1. Core SDK (`betche_core`)
- **Process Enumeration & Safe Handles**: Enumerates running Windows processes with architecture detection (`x64` / `x86` WoW64). `ProcessSession` manages handles via context manager + `weakref.finalize`, supports automatic read-only fallback (`can_write`), and cleanly enumerates regions via `VirtualQueryEx`.
- **Fast Parallel Memory Scanner**: Scans across CPU threads (`ThreadPoolExecutor`) with NumPy vectorized buffer views (`try_read_buffer` zero-copy reads) and coalesced `ReadProcessMemory` batches on iterative filtering:
  - **Types**: `int8`, `int16`, `int32`, `int64`, `uint8`, `uint16`, `uint32`, `uint64`, `float32`, `float64`, `bytes` (AoB), `utf8`, `utf16` (`utf-16-le`).
  - **AoB Pattern Matching**: Supports space-separated and compact hex patterns with byte wildcards (`?`, `??`) and nibble wildcards (`4?`, `?B`).
  - **Scan Modes**: `exact`, `unknown` (snapshot initial state), `increased`, `decreased`, `changed`, `unchanged`, and `range`.
  - **Alignment & Filtering**: Configurable alignment (`Auto`, `1-byte`, `4-byte`, `8-byte`), writable/executable region filters, address bounds, and case-sensitivity toggle for strings.
- **Multi-Level Pointer Engine**: Builds an aligned in-memory pointer map and performs breadth-first backward search (`PointerScanner.scan`) to discover chains rooted at loaded PE modules (`"app.exe"+0x1A20 -> [+0x8, +0x8, +0x0]`) or custom base addresses, plus `rescan_pointer_chains()` to filter out coincidental matches after reallocation.
- **PE Inspection & Capstone Disassembler**: Parses in-memory PE32 / PE32+ export directories (`get_module_exports`), resolves symbol expressions (`"kernel32.dll!GetTickCount64+0x4"`), disassembles x86/x64 instructions with symbol annotations (`Disassembler`), and renders formatted hex dumps (`format_hex_dump`).
- **Watchlist & Value Freezing**: Thread-safe `Watchlist` tracking direct addresses and dynamic `PointerChain` entries, JSON save/load (`save_json` / `load_json`), and background `FreezeManager`.

### 2. Dark-Mode Desktop UI (`betche_ui`)
- **Process Picker**: Filter live by process name, PID, or executable path; attach RW or Read-Only.
- **Memory Scanner**: Non-blocking background worker with `Cancel`, `GiB`/`MiB` progress reporting (64-bit safe), live value updates, and context menu actions (`Add to Watchlist`, `Find Pointers`, `Disassemble`, `Browse Hex Dump`).
- **Watchlist / Address Table**: Persistent bottom split panel with `Freeze` checkboxes, inline editing for labels/types/values, manual address & pointer dialog, and JSON import/export.
- **Pointer Scanner, Disassembler & Python Console**: Dedicated workspace tabs sharing the live `ProcessSession`, `ScanSession`, `Watchlist`, and `FreezeManager`.

---

## Setup & Installation

**Requirements**:
- Windows 10 / 11 (x64)
- Python **3.11+**
- Optional: MinGW `gcc` (only needed to run the compiled native PE target tests in `tests/test_pointer.py` and `tests/test_disasm_scripting.py`)

```powershell
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Option A — Install using requirements.txt + editable local package
pip install --upgrade pip
pip install -r requirements.txt
pip install -e .

# 2. Option B — Or install directly from pyproject.toml
pip install --upgrade pip setuptools wheel
pip install -e ".[dev]"
```

---

## Usage

### Launch the Desktop UI
```powershell
python -m betche_ui
# or via installed script:
betche
```

### Practice with the Dummy Target
Start the interactive dummy target in a separate terminal, attach to `python.exe` from BetChe, and practice scanning/modifying `HP`, `Mana`, `Gold`, `Score`, `Name`, AoB patterns, or following the `Root -> World -> Player` pointer chain:

```powershell
python targets\dummy_target.py
```

Interactive commands inside the dummy target:
- `s` — print current stats & base pointer addresses
- `d` — decrease HP by 15 and Mana by 2.5
- `h` — increase HP by 25 and Mana by 5.0
- `g` — add 50 Gold
- `r` — reallocate `PlayerStats` to a new address (tests pointer chain resilience)
- `q` — quit

---

## SDK Examples

### Attaching, Scanning, and Filtering
```python
from betche_core import ProcessSession, ScanMode, ScanOptions, ScanSession, ValueType

with ProcessSession.open_by_name("python.exe") as session:
    scan = ScanSession(session, ValueType.INT32, options=ScanOptions(alignment=4))
    hits = scan.first_scan(100, mode=ScanMode.EXACT)
    print(f"Initial hits: {hits}")

    # After the target value changes to 75:
    hits = scan.next_scan(75, mode=ScanMode.EXACT)
    for item in scan.get_results(limit=10, refresh_live=True):
        print(f"0x{item.address:012X} = {item.value} ({item.region_label})")
```

### AoB Pattern Scan, Pointer Resolution, and Disassembly
```python
from betche_core import (
    Disassembler,
    MemoryScanner,
    PointerChain,
    ProcessSession,
    ScanOptions,
    resolve_pointer_chain,
)

with ProcessSession.open(12345) as session:
    # AoB scan across executable regions
    scanner = MemoryScanner(session)
    matches = scanner.scan_aob(
        "48 8B ?? ?? 48 85 C0",
        options=ScanOptions(writable_only=False, executable_only=True),
    )

    # Resolve a multi-level pointer chain
    chain = PointerChain(module="game.exe", base_offset=0x1A2B0, offsets=(0x18, 0x30, 0x08))
    target_addr = resolve_pointer_chain(session, chain)

    # Disassemble instructions around a symbol or address
    disasm = Disassembler(session)
    for insn in disasm.disassemble("kernel32.dll!GetTickCount64", max_instructions=8):
        print(f"0x{insn.address:012X}  {insn.bytes_hex:<22}  {insn.mnemonic} {insn.op_str}")
```

### Built-in Python Scripting Console Helpers
Inside the **Python Console** tab (or via `ScriptingEngine`), the following objects and functions are pre-bound to the active session:

| Helper / Variable | Purpose |
|---|---|
| `session`, `scanner`, `watchlist`, `freeze_manager`, `disassembler` | Live SDK instances bound to the current attached process |
| `read(addr, value_type="int32", length=64)` | Read typed value from an integer address or symbol (`"mod+0x10"`) |
| `write(addr, value, value_type="int32")` | Write typed value to memory |
| `resolve(expr)` | Resolve `"mod.dll!Export+0x4"` or `"mod+0x100"` to an address |
| `scan(value=None, value_type="int32", mode="exact")` | Start a new scan on the attached process |
| `next_scan(value=None, mode="exact")` | Filter current scan results |
| `results(limit=50, refresh=True)` | Return `ScanResultItem` entries |
| `watch(addr, value_type="int32", label="Script Watch", freeze=False)` | Add an address or `PointerChain` to the Watchlist |
| `disasm(addr, count=20)` | Disassemble `count` instructions starting at `addr` |
| `modules()` / `exports(module_name)` | List loaded modules or parse PE exports |

---

## Running Tests

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest tests/
```

The test suite verifies:
- Win32 process enumeration, handle lifecycle, region queries, typed memory I/O, and PE export parsing
- Numeric, float, AoB wildcard, UTF-8/UTF-16, unaligned, unknown-initial, coalesced multi-span, and cancelled scans
- Multi-level pointer resolution across heap reallocation and native PE static-root pointer discovery/rescanning
- x86/x64 Capstone disassembly, Watchlist JSON persistence, live `FreezeManager`, and `ScriptingEngine` execution
- Headless PySide6 UI workflows, >2 GiB progress reporting, and 64-bit signal handling

---

## Building Windows Executables & Releases

Download pre-built Windows x64 binaries (`BetChe-Setup-*.exe`, standalone `BetChe-*.exe`, or portable `.zip`) from the [GitHub Releases](https://github.com/SnehanuBose/BetChe/releases) page.

To build locally:

```powershell
.\.venv\Scripts\Activate.ps1
pip install pyinstaller
.\scripts\build_release.ps1 -Version 0.1.0
```

This generates `dist\BetChe-v0.1.0-win64.zip`, `dist\BetChe-v0.1.0-win64.exe`, and (when Inno Setup 6 is installed) `dist\BetChe-Setup-v0.1.0-win64.exe`. Pushing a version tag (`git tag v0.1.0 && git push origin v0.1.0`) automatically builds and publishes all release artifacts via GitHub Actions.

---

## License

MIT
