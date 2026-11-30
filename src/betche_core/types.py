"""Core domain types, specifications, and exceptions for BetChe."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import struct
from typing import Any


class BetCheError(Exception):
    """Base exception for all BetChe SDK errors."""


class ProcessAttachError(BetCheError):
    """Raised when attaching to a target process fails."""


class ProcessNotAttachedError(BetCheError):
    """Raised when an operation requires an open process session."""


class MemoryAccessError(BetCheError):
    """Raised when reading or writing process memory fails."""


class InvalidPatternError(BetCheError):
    """Raised when an AoB pattern or value input is malformed."""


class PointerResolutionError(BetCheError):
    """Raised when a pointer chain cannot be resolved."""


class SymbolResolutionError(BetCheError):
    """Raised when an address/module/export expression cannot be resolved."""


class ValueType(str, Enum):
    """Supported memory value types for scanning, watching, and editing."""

    INT8 = "int8"
    INT16 = "int16"
    INT32 = "int32"
    INT64 = "int64"
    UINT8 = "uint8"
    UINT16 = "uint16"
    UINT32 = "uint32"
    UINT64 = "uint64"
    FLOAT32 = "float32"
    FLOAT64 = "float64"
    BYTES = "bytes"
    UTF8 = "utf8"
    UTF16 = "utf16"


class ScanMode(str, Enum):
    """Supported first-scan and iterative filtering modes."""

    EXACT = "exact"
    INCREASED = "increased"
    DECREASED = "decreased"
    CHANGED = "changed"
    UNCHANGED = "unchanged"
    RANGE = "range"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ValueTypeSpec:
    """Binary layout and validation metadata for a ValueType."""

    value_type: ValueType
    label: str
    struct_fmt: str | None
    numpy_dtype: str | None
    size: int
    is_numeric: bool
    is_float: bool = False
    is_signed: bool = False
    min_value: int | float | None = None
    max_value: int | float | None = None


VALUE_TYPE_SPECS: dict[ValueType, ValueTypeSpec] = {
    ValueType.INT8: ValueTypeSpec(
        ValueType.INT8, "Int8 (1B)", "<b", "<i1", 1, True, False, True, -128, 127
    ),
    ValueType.INT16: ValueTypeSpec(
        ValueType.INT16, "Int16 (2B)", "<h", "<i2", 2, True, False, True, -32768, 32767
    ),
    ValueType.INT32: ValueTypeSpec(
        ValueType.INT32,
        "Int32 (4B)",
        "<i",
        "<i4",
        4,
        True,
        False,
        True,
        -2147483648,
        2147483647,
    ),
    ValueType.INT64: ValueTypeSpec(
        ValueType.INT64,
        "Int64 (8B)",
        "<q",
        "<i8",
        8,
        True,
        False,
        True,
        -(1 << 63),
        (1 << 63) - 1,
    ),
    ValueType.UINT8: ValueTypeSpec(
        ValueType.UINT8, "UInt8 (1B)", "<B", "<u1", 1, True, False, False, 0, 255
    ),
    ValueType.UINT16: ValueTypeSpec(
        ValueType.UINT16, "UInt16 (2B)", "<H", "<u2", 2, True, False, False, 0, 65535
    ),
    ValueType.UINT32: ValueTypeSpec(
        ValueType.UINT32,
        "UInt32 (4B)",
        "<I",
        "<u4",
        4,
        True,
        False,
        False,
        0,
        (1 << 32) - 1,
    ),
    ValueType.UINT64: ValueTypeSpec(
        ValueType.UINT64,
        "UInt64 (8B)",
        "<Q",
        "<u8",
        8,
        True,
        False,
        False,
        0,
        (1 << 64) - 1,
    ),
    ValueType.FLOAT32: ValueTypeSpec(
        ValueType.FLOAT32, "Float32 (4B)", "<f", "<f4", 4, True, True, True
    ),
    ValueType.FLOAT64: ValueTypeSpec(
        ValueType.FLOAT64, "Float64 (8B)", "<d", "<f8", 8, True, True, True
    ),
    ValueType.BYTES: ValueTypeSpec(
        ValueType.BYTES, "Bytes / AoB", None, None, 1, False
    ),
    ValueType.UTF8: ValueTypeSpec(
        ValueType.UTF8, "String (UTF-8)", None, None, 1, False
    ),
    ValueType.UTF16: ValueTypeSpec(
        ValueType.UTF16, "String (UTF-16)", None, None, 2, False
    ),
}


_TYPE_ALIASES: dict[str, ValueType] = {
    "i8": ValueType.INT8,
    "sbyte": ValueType.INT8,
    "int8": ValueType.INT8,
    "i16": ValueType.INT16,
    "short": ValueType.INT16,
    "int16": ValueType.INT16,
    "i32": ValueType.INT32,
    "int": ValueType.INT32,
    "int32": ValueType.INT32,
    "i64": ValueType.INT64,
    "long": ValueType.INT64,
    "int64": ValueType.INT64,
    "u8": ValueType.UINT8,
    "byte": ValueType.UINT8,
    "uint8": ValueType.UINT8,
    "u16": ValueType.UINT16,
    "ushort": ValueType.UINT16,
    "uint16": ValueType.UINT16,
    "u32": ValueType.UINT32,
    "uint": ValueType.UINT32,
    "uint32": ValueType.UINT32,
    "u64": ValueType.UINT64,
    "ulong": ValueType.UINT64,
    "uint64": ValueType.UINT64,
    "f32": ValueType.FLOAT32,
    "float": ValueType.FLOAT32,
    "float32": ValueType.FLOAT32,
    "f64": ValueType.FLOAT64,
    "double": ValueType.FLOAT64,
    "float64": ValueType.FLOAT64,
    "aob": ValueType.BYTES,
    "bytes": ValueType.BYTES,
    "bytearray": ValueType.BYTES,
    "byte_array": ValueType.BYTES,
    "utf8": ValueType.UTF8,
    "utf-8": ValueType.UTF8,
    "str": ValueType.UTF8,
    "string": ValueType.UTF8,
    "utf16": ValueType.UTF16,
    "utf-16": ValueType.UTF16,
    "utf16le": ValueType.UTF16,
    "utf-16-le": ValueType.UTF16,
}


def parse_value_type(raw: str | ValueType) -> ValueType:
    """Normalize user or serialized value type identifiers to ValueType."""
    if isinstance(raw, ValueType):
        return raw
    key = raw.strip().lower()
    if key in _TYPE_ALIASES:
        return _TYPE_ALIASES[key]
    raise ValueError(f"Unsupported value type: {raw!r}")


def parse_value_input(
    raw: str | int | float | bytes,
    value_type: ValueType | str,
    *,
    is_hex: bool = False,
) -> Any:
    """Parse a raw user value into its Python representation for a ValueType."""
    vtype = parse_value_type(value_type)
    spec = VALUE_TYPE_SPECS[vtype]

    if vtype == ValueType.BYTES:
        if isinstance(raw, (bytes, bytearray)):
            return bytes(raw)
        if not isinstance(raw, str):
            raise InvalidPatternError("AoB / byte values must be a string or bytes")
        cleaned = raw.strip()
        if not cleaned:
            raise InvalidPatternError("Byte pattern cannot be empty")
        return cleaned

    if vtype in (ValueType.UTF8, ValueType.UTF16):
        if isinstance(raw, bytes):
            encoding = "utf-8" if vtype == ValueType.UTF8 else "utf-16-le"
            return raw.decode(encoding, errors="replace")
        return str(raw)

    if spec.is_float:
        if isinstance(raw, (int, float)):
            return float(raw)
        text = str(raw).strip()
        if is_hex or text.lower().startswith("0x"):
            # Interpret hex literal as raw IEEE-754 bit pattern when requested.
            bits = int(text, 16)
            fmt_int = "<I" if vtype == ValueType.FLOAT32 else "<Q"
            return struct.unpack(spec.struct_fmt, struct.pack(fmt_int, bits))[0]
        return float(text)

    # Integer types
    if isinstance(raw, bool):
        val = int(raw)
    elif isinstance(raw, int):
        val = raw
    elif isinstance(raw, float):
        val = int(raw)
    else:
        text = str(raw).strip()
        if not text:
            raise ValueError("Numeric value cannot be empty")
        base = 16 if (is_hex or text.lower().startswith(("0x", "-0x", "+0x"))) else 10
        val = int(text, base)

    if spec.min_value is not None and spec.max_value is not None:
        if val < spec.min_value or val > spec.max_value:
            raise OverflowError(
                f"Value {val} out of range for {vtype.value} "
                f"[{spec.min_value}, {spec.max_value}]"
            )
    return val


def pack_value(value: Any, value_type: ValueType | str) -> bytes:
    """Serialize a typed Python value into little-endian bytes."""
    vtype = parse_value_type(value_type)
    spec = VALUE_TYPE_SPECS[vtype]
    if spec.is_numeric:
        parsed = parse_value_input(value, vtype)
        assert spec.struct_fmt is not None
        return struct.pack(spec.struct_fmt, parsed)
    if vtype == ValueType.UTF8:
        return str(value).encode("utf-8")
    if vtype == ValueType.UTF16:
        return str(value).encode("utf-16-le")
    if vtype == ValueType.BYTES:
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        tokens = str(value).replace(",", " ").split()
        if len(tokens) == 1 and len(tokens[0]) > 2 and len(tokens[0]) % 2 == 0:
            return bytes.fromhex(tokens[0])
        return bytes(int(tok, 16) for tok in tokens)
    raise ValueError(f"Cannot pack value of type {vtype}")


def unpack_value(data: bytes, value_type: ValueType | str) -> Any:
    """Deserialize little-endian bytes into a typed Python value."""
    vtype = parse_value_type(value_type)
    spec = VALUE_TYPE_SPECS[vtype]
    if spec.is_numeric:
        assert spec.struct_fmt is not None
        if len(data) < spec.size:
            raise ValueError(f"Need {spec.size} bytes for {vtype.value}, got {len(data)}")
        return struct.unpack(spec.struct_fmt, data[: spec.size])[0]
    if vtype == ValueType.UTF8:
        raw = data.split(b"\x00", 1)[0]
        return raw.decode("utf-8", errors="replace")
    if vtype == ValueType.UTF16:
        even_len = (len(data) // 2) * 2
        text = data[:even_len].decode("utf-16-le", errors="replace")
        return text.split("\x00", 1)[0]
    if vtype == ValueType.BYTES:
        return bytes(data)
    raise ValueError(f"Cannot unpack value of type {vtype}")


def format_value(value: Any, value_type: ValueType | str, *, as_hex: bool = False) -> str:
    """Format a typed value for UI tables and CLI logs."""
    if value is None:
        return "??"
    vtype = parse_value_type(value_type)
    spec = VALUE_TYPE_SPECS[vtype]
    if vtype == ValueType.BYTES:
        if isinstance(value, (bytes, bytearray)):
            return " ".join(f"{b:02X}" for b in value)
        return str(value)
    if vtype in (ValueType.UTF8, ValueType.UTF16):
        return str(value)
    if spec.is_float:
        if as_hex:
            fmt_int = "<I" if vtype == ValueType.FLOAT32 else "<Q"
            bits = struct.unpack(fmt_int, struct.pack(spec.struct_fmt, float(value)))[0]
            return f"0x{bits:0{spec.size * 2}X}"
        return f"{float(value):.6g}"
    int_val = int(value)
    if as_hex:
        mask = (1 << (spec.size * 8)) - 1
        return f"0x{(int_val & mask):0{spec.size * 2}X}"
    return str(int_val)


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    """Metadata describing an enumerated Windows process."""

    pid: int
    name: str
    parent_pid: int = 0
    thread_count: int = 0
    exe_path: str = ""
    is_64bit: bool | None = None

    @property
    def arch_label(self) -> str:
        if self.is_64bit is True:
            return "x64"
        if self.is_64bit is False:
            return "x86"
        return "?"


@dataclass(frozen=True, slots=True)
class MemoryRegion:
    """Virtual memory region returned by VirtualQueryEx."""

    base_address: int
    allocation_base: int
    allocation_protect: int
    region_size: int
    state: int
    protect: int
    mem_type: int

    @property
    def end_address(self) -> int:
        return self.base_address + self.region_size

    @property
    def is_committed(self) -> bool:
        return self.state == 0x1000  # MEM_COMMIT

    @property
    def is_guard(self) -> bool:
        return bool(self.protect & 0x100)  # PAGE_GUARD

    @property
    def is_readable(self) -> bool:
        if not self.is_committed or self.is_guard:
            return False
        base_prot = self.protect & 0xFF
        return base_prot in (0x02, 0x04, 0x08, 0x20, 0x40, 0x80)

    @property
    def is_writable(self) -> bool:
        if not self.is_committed or self.is_guard:
            return False
        base_prot = self.protect & 0xFF
        return base_prot in (0x04, 0x08, 0x40, 0x80)

    @property
    def is_executable(self) -> bool:
        if not self.is_committed or self.is_guard:
            return False
        base_prot = self.protect & 0xFF
        return base_prot in (0x10, 0x20, 0x40, 0x80)

    @property
    def is_private(self) -> bool:
        return self.mem_type == 0x20000  # MEM_PRIVATE

    @property
    def is_mapped(self) -> bool:
        return self.mem_type == 0x40000  # MEM_MAPPED

    @property
    def is_image(self) -> bool:
        return self.mem_type == 0x1000000  # MEM_IMAGE

    @property
    def protect_str(self) -> str:
        base = self.protect & 0xFF
        mapping = {
            0x01: "---",
            0x02: "R--",
            0x04: "RW-",
            0x08: "RWC",
            0x10: "--X",
            0x20: "R-X",
            0x40: "RWX",
            0x80: "RWCX",
        }
        text = mapping.get(base, f"0x{base:02X}")
        if self.is_guard:
            text += "+G"
        return text

    @property
    def type_str(self) -> str:
        if self.is_image:
            return "IMAGE"
        if self.is_mapped:
            return "MAPPED"
        if self.is_private:
            return "PRIVATE"
        return f"0x{self.mem_type:X}"


@dataclass(frozen=True, slots=True)
class ModuleInfo:
    """Loaded PE module inside an inspected process."""

    name: str
    base_address: int
    size: int
    exe_path: str = ""

    @property
    def end_address(self) -> int:
        return self.base_address + self.size

    def contains(self, address: int) -> bool:
        return self.base_address <= address < self.end_address


@dataclass(frozen=True, slots=True)
class ExportInfo:
    """Exported function or symbol from a PE module's export table."""

    module_name: str
    name: str
    ordinal: int
    address: int
    rva: int
    forwarded_to: str | None = None

    @property
    def full_name(self) -> str:
        return f"{self.module_name}!{self.name}"


@dataclass(slots=True)
class ScanOptions:
    """Configuration controlling how memory regions are filtered and scanned."""

    alignment: int | None = None  # None -> auto (type size for numeric, 1 for bytes/strings)
    writable_only: bool = True
    executable_only: bool = False
    include_private: bool = True
    include_image: bool = True
    include_mapped: bool = False
    start_address: int = 0
    end_address: int = 0x7FFFFFFFFFFF
    case_sensitive: bool = True
    float_epsilon: float | None = None
    max_workers: int | None = None
    chunk_size: int = 4 * 1024 * 1024  # 4 MiB


@dataclass(frozen=True, slots=True)
class ScanResultItem:
    """Single scan match presented to SDK consumers or UI tables."""

    address: int
    value: Any
    previous_value: Any = None
    value_type: ValueType = ValueType.INT32
    region_label: str = ""


@dataclass(frozen=True, slots=True)
class PointerChain:
    """Multi-level pointer path from a static module or fixed root address."""

    base_address: int = 0
    module: str | None = None
    base_offset: int = 0
    offsets: tuple[int, ...] = ()

    def format(self) -> str:
        if self.module:
            root = f'"{self.module}"+0x{self.base_offset:X}'
        else:
            root = f"0x{self.base_address:X}"
        if not self.offsets:
            return root
        hops = ", ".join(
            f"+0x{o:X}" if o >= 0 else f"-0x{-o:X}" for o in self.offsets
        )
        return f"{root} -> [{hops}]"

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "base_offset": self.base_offset,
            "base_address": f"0x{self.base_address:X}" if self.base_address else None,
            "offsets": list(self.offsets),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PointerChain:
        raw_base_addr = data.get("base_address")
        if isinstance(raw_base_addr, str):
            base_addr = int(raw_base_addr, 16) if raw_base_addr.lower().startswith("0x") else int(raw_base_addr)
        elif isinstance(raw_base_addr, int):
            base_addr = raw_base_addr
        else:
            base_addr = 0
        raw_base_off = data.get("base_offset", 0)
        if isinstance(raw_base_off, str):
            base_off = int(raw_base_off, 16) if raw_base_off.lower().startswith("0x") else int(raw_base_off)
        else:
            base_off = int(raw_base_off)
        offsets = tuple(int(x, 0) if isinstance(x, str) else int(x) for x in data.get("offsets", []))
        return cls(
            base_address=base_addr,
            module=data.get("module"),
            base_offset=base_off,
            offsets=offsets,
        )


@dataclass(frozen=True, slots=True)
class DisasmInstruction:
    """Single decoded x86/x64 instruction with optional symbol annotation."""

    address: int
    raw_bytes: bytes
    mnemonic: str
    op_str: str
    symbol: str = ""
    target_symbol: str = ""

    @property
    def bytes_hex(self) -> str:
        return " ".join(f"{b:02X}" for b in self.raw_bytes)


@dataclass(slots=True)
class WatchEntry:
    """Persistent watchlist / address table entry."""

    entry_id: str
    label: str
    value_type: ValueType
    address: int | None = None
    pointer_chain: PointerChain | None = None
    frozen: bool = False
    freeze_value: Any = None
    string_length: int = 64
    byte_length: int = 8
    display_hex: bool = False
    last_value: Any = field(default=None, repr=False)
    last_resolved_address: int | None = field(default=None, repr=False)
    error: str | None = field(default=None, repr=False)

    def location_str(self) -> str:
        if self.pointer_chain is not None:
            return self.pointer_chain.format()
        if self.address is not None:
            return f"0x{self.address:012X}"
        return "<unresolved>"

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.entry_id,
            "label": self.label,
            "value_type": self.value_type.value,
            "address": f"0x{self.address:X}" if self.address is not None else None,
            "pointer_chain": self.pointer_chain.to_dict() if self.pointer_chain else None,
            "frozen": self.frozen,
            "freeze_value": (
                self.freeze_value.hex()
                if isinstance(self.freeze_value, (bytes, bytearray))
                else self.freeze_value
            ),
            "string_length": self.string_length,
            "byte_length": self.byte_length,
            "display_hex": self.display_hex,
        }
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WatchEntry:
        vtype = parse_value_type(data["value_type"])
        raw_addr = data.get("address")
        addr: int | None = None
        if isinstance(raw_addr, str) and raw_addr.strip():
            addr = int(raw_addr, 0)
        elif isinstance(raw_addr, int):
            addr = raw_addr

        raw_chain = data.get("pointer_chain")
        chain = PointerChain.from_dict(raw_chain) if isinstance(raw_chain, dict) else None

        freeze_val = data.get("freeze_value")
        if vtype == ValueType.BYTES and isinstance(freeze_val, str):
            try:
                freeze_val = bytes.fromhex(freeze_val.replace(" ", ""))
            except ValueError:
                pass

        return cls(
            entry_id=str(data.get("id", "")),
            label=str(data.get("label", "Entry")),
            value_type=vtype,
            address=addr,
            pointer_chain=chain,
            frozen=bool(data.get("frozen", False)),
            freeze_value=freeze_val,
            string_length=int(data.get("string_length", 64)),
            byte_length=int(data.get("byte_length", 8)),
            display_hex=bool(data.get("display_hex", False)),
        )
