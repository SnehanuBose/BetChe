"""x86/x64 disassembly and hex dump inspection using Capstone."""

from __future__ import annotations

import re

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from betche_core.process import ProcessSession
from betche_core.types import DisasmInstruction, ModuleInfo

_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")


class Disassembler:
    """Disassembles target process code around an address with symbol annotation."""

    def __init__(self, session: ProcessSession) -> None:
        self.session = session
        mode = CS_MODE_64 if session.is_64bit else CS_MODE_32
        self._cs = Cs(CS_ARCH_X86, mode)
        self._cs.detail = False
        self._addr_to_symbol: dict[int, str] = {}
        self._indexed_modules: set[str] = set()

    def _index_module_exports(self, mod: ModuleInfo) -> None:
        key = f"{mod.name.lower()}@{mod.base_address:X}"
        if key in self._indexed_modules:
            return
        self._indexed_modules.add(key)
        try:
            exports = self.session.get_module_exports(mod)
        except Exception:
            return
        for exp in exports:
            if not exp.forwarded_to:
                self._addr_to_symbol[exp.address] = exp.full_name

    def annotate_address(self, address: int) -> str:
        """Return an export symbol name or 'module+0xOff' for address if known."""
        mod = self.session.find_module_for_address(address)
        if mod is None:
            return ""
        self._index_module_exports(mod)
        sym = self._addr_to_symbol.get(address)
        if sym:
            return sym
        return f"{mod.name}+0x{address - mod.base_address:X}"

    def disassemble(
        self,
        address: int | str,
        *,
        byte_count: int = 128,
        max_instructions: int | None = None,
    ) -> list[DisasmInstruction]:
        """Disassemble instructions starting at address (int or symbol expression)."""
        base_addr = (
            self.session.resolve_symbol(address) if isinstance(address, str) else int(address)
        )
        raw = self.session.read_bytes(base_addr, byte_count, allow_partial=True)
        instructions: list[DisasmInstruction] = []

        for insn in self._cs.disasm(raw, base_addr):
            sym = self.annotate_address(insn.address)
            target_sym = ""
            if insn.mnemonic.startswith(("call", "j", "loop")):
                match = _HEX_ADDR_RE.search(insn.op_str)
                if match:
                    try:
                        target_addr = int(match.group(0), 16)
                        target_sym = self.annotate_address(target_addr)
                    except ValueError:
                        pass

            instructions.append(
                DisasmInstruction(
                    address=int(insn.address),
                    raw_bytes=bytes(insn.bytes),
                    mnemonic=insn.mnemonic,
                    op_str=insn.op_str,
                    symbol=sym,
                    target_symbol=target_sym,
                )
            )
            if max_instructions is not None and len(instructions) >= max_instructions:
                break
        return instructions


def format_hex_dump(data: bytes, base_address: int, *, width: int = 16) -> str:
    """Format raw bytes as a classic address | hex | ASCII dump."""
    lines: list[str] = []
    for off in range(0, len(data), width):
        chunk = data[off : off + width]
        hex_cols = " ".join(f"{b:02X}" for b in chunk)
        hex_padded = hex_cols.ljust(width * 3 - 1)
        ascii_col = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{base_address + off:012X}  {hex_padded}  |{ascii_col}|")
    return "\n".join(lines)
