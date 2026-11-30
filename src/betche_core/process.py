"""Process enumeration, safe handle lifecycle, memory I/O, and PE module/export inspection."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import struct
import threading
from typing import Any
import weakref

from betche_core import win32
from betche_core.types import (
    ExportInfo,
    MemoryAccessError,
    MemoryRegion,
    ModuleInfo,
    ProcessAttachError,
    ProcessInfo,
    ProcessNotAttachedError,
    SymbolResolutionError,
    ValueType,
    pack_value,
    parse_value_type,
    unpack_value,
)


def enumerate_processes(*, enrich: bool = True) -> list[ProcessInfo]:
    """Enumerate running Windows processes using CreateToolhelp32Snapshot."""
    snap = win32.CreateToolhelp32Snapshot(win32.TH32CS_SNAPPROCESS, 0)
    if not snap or snap == win32.INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        raise OSError(err, f"Failed to snapshot processes: {win32.format_win32_error(err)}")

    processes: list[ProcessInfo] = []
    entry = win32.PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(win32.PROCESSENTRY32W)

    try:
        if not win32.Process32FirstW(snap, ctypes.byref(entry)):
            err = ctypes.get_last_error()
            if err != win32.ERROR_NO_MORE_FILES:
                raise OSError(err, win32.format_win32_error(err))
            return processes

        while True:
            pid = int(entry.th32ProcessID)
            name = entry.szExeFile
            exe_path = ""
            is_64bit: bool | None = None

            if enrich and pid > 4:
                h = win32.OpenProcess(win32.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if h:
                    try:
                        exe_path = win32.query_process_image_path(int(h))
                        is_64bit = win32.is_process_64bit(int(h))
                    finally:
                        win32.CloseHandle(h)

            processes.append(
                ProcessInfo(
                    pid=pid,
                    name=name,
                    parent_pid=int(entry.th32ParentProcessID),
                    thread_count=int(entry.cntThreads),
                    exe_path=exe_path,
                    is_64bit=is_64bit,
                )
            )

            if not win32.Process32NextW(snap, ctypes.byref(entry)):
                break
    finally:
        win32.CloseHandle(snap)

    processes.sort(key=lambda p: (p.name.lower(), p.pid))
    return processes


def _close_handle_finalizer(handle_box: list[int | None]) -> None:
    handle = handle_box[0]
    if handle:
        handle_box[0] = None
        win32.CloseHandle(handle)


class ProcessSession:
    """Safe, context-managed session attached to a single Windows process."""

    def __init__(
        self,
        pid: int,
        handle: int,
        *,
        can_write: bool,
        name: str = "",
        exe_path: str = "",
        is_64bit: bool = True,
    ) -> None:
        self.pid = pid
        self._handle_box: list[int | None] = [handle]
        self._finalizer = weakref.finalize(self, _close_handle_finalizer, self._handle_box)
        self._lock = threading.RLock()
        self.can_write = can_write
        self.exe_path = exe_path or win32.query_process_image_path(handle)
        self.process_name = name or (os.path.basename(self.exe_path) if self.exe_path else f"pid:{pid}")
        self.is_64bit = is_64bit
        self.pointer_size = 8 if is_64bit else 4
        self._modules_cache: list[ModuleInfo] | None = None
        self._exports_cache: dict[str, list[ExportInfo]] = {}

    @classmethod
    def open(
        cls,
        pid: int,
        *,
        read_only: bool = False,
        fallback_read_only: bool = True,
        name: str = "",
    ) -> ProcessSession:
        """Open a target process using standard Win32 OpenProcess."""
        if pid <= 0:
            raise ProcessAttachError(f"Invalid process ID: {pid}")

        can_write = not read_only
        access = win32.PROCESS_RO_ACCESS if read_only else win32.PROCESS_RW_ACCESS
        handle = win32.OpenProcess(access, False, pid)

        if not handle and not read_only and fallback_read_only:
            err = ctypes.get_last_error()
            if err == win32.ERROR_ACCESS_DENIED:
                handle = win32.OpenProcess(win32.PROCESS_RO_ACCESS, False, pid)
                can_write = False

        if not handle:
            err = ctypes.get_last_error()
            raise ProcessAttachError(
                f"Failed to attach to PID {pid}: {win32.format_win32_error(err)}"
            )

        handle_int = int(handle)
        try:
            is_64 = win32.is_process_64bit(handle_int)
            exe_path = win32.query_process_image_path(handle_int)
        except Exception:
            win32.CloseHandle(handle)
            raise

        return cls(
            pid=pid,
            handle=handle_int,
            can_write=can_write,
            name=name,
            exe_path=exe_path,
            is_64bit=is_64,
        )

    @classmethod
    def open_by_name(
        cls,
        process_name: str,
        *,
        read_only: bool = False,
        fallback_read_only: bool = True,
    ) -> ProcessSession:
        """Find a running process by executable name (case-insensitive) and attach."""
        target = process_name.strip().lower()
        for proc in enumerate_processes(enrich=False):
            if proc.name.lower() == target:
                return cls.open(
                    proc.pid,
                    read_only=read_only,
                    fallback_read_only=fallback_read_only,
                    name=proc.name,
                )
        raise ProcessAttachError(f"No running process found with name {process_name!r}")

    @property
    def is_open(self) -> bool:
        return self._handle_box[0] is not None

    @property
    def handle(self) -> int:
        h = self._handle_box[0]
        if not h:
            raise ProcessNotAttachedError("Process session has been closed")
        return h

    def is_alive(self) -> bool:
        h = self._handle_box[0]
        return bool(h and win32.is_process_alive(h))

    def close(self) -> None:
        with self._lock:
            if self._handle_box[0] is not None:
                self._finalizer()

    def __enter__(self) -> ProcessSession:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # -----------------------------------------------------------------------
    # Virtual Memory Queries & I/O
    # -----------------------------------------------------------------------

    def query_regions(
        self,
        *,
        readable_only: bool = False,
        writable_only: bool = False,
        executable_only: bool = False,
        start_address: int = 0,
        end_address: int | None = None,
    ) -> list[MemoryRegion]:
        """Enumerate virtual memory regions using VirtualQueryEx."""
        handle = self.handle
        sys_min, sys_max, _ = win32.get_system_address_bounds()
        max_cap = 0x7FFFFFFF if not self.is_64bit else sys_max
        cursor = max(sys_min, start_address)
        limit = min(max_cap, end_address) if end_address is not None else max_cap

        mbi = win32.MEMORY_BASIC_INFORMATION()
        mbi_size = ctypes.sizeof(mbi)
        regions: list[MemoryRegion] = []

        while cursor < limit:
            ret = win32.VirtualQueryEx(handle, ctypes.c_void_p(cursor), ctypes.byref(mbi), mbi_size)
            if ret == 0:
                break

            base = int(mbi.BaseAddress)
            size = int(mbi.RegionSize)
            if size <= 0:
                break

            region = MemoryRegion(
                base_address=base,
                allocation_base=int(mbi.AllocationBase),
                allocation_protect=int(mbi.AllocationProtect),
                region_size=size,
                state=int(mbi.State),
                protect=int(mbi.Protect),
                mem_type=int(mbi.Type),
            )

            next_cursor = base + size
            if next_cursor <= cursor:
                break
            cursor = next_cursor

            if region.base_address >= limit:
                break
            if readable_only and not region.is_readable:
                continue
            if writable_only and not region.is_writable:
                continue
            if executable_only and not region.is_executable:
                continue

            regions.append(region)

        return regions

    def try_read_buffer(
        self,
        address: int,
        size: int,
        *,
        allow_partial: bool = False,
    ) -> bytearray | None:
        """Read bytes into a mutable bytearray (zero extra copy), or None on failure."""
        if size <= 0:
            return bytearray()
        if address <= 0:
            return None

        h = self._handle_box[0]
        if not h:
            return None

        buf = bytearray(size)
        c_buf = (ctypes.c_ubyte * size).from_buffer(buf)
        bytes_read = win32.SIZE_T(0)
        ok = win32.ReadProcessMemory(
            h,
            ctypes.c_void_p(address),
            c_buf,
            size,
            ctypes.byref(bytes_read),
        )
        read_count = int(bytes_read.value)
        if ok and read_count == size:
            return buf
        if allow_partial and read_count > 0:
            del buf[read_count:]
            return buf
        return None

    def try_read_bytes(
        self,
        address: int,
        size: int,
        *,
        allow_partial: bool = False,
    ) -> bytes | None:
        """Read bytes from target memory, returning None on access error."""
        buf = self.try_read_buffer(address, size, allow_partial=allow_partial)
        return bytes(buf) if buf is not None else None

    def read_bytes(
        self,
        address: int,
        size: int,
        *,
        allow_partial: bool = False,
    ) -> bytes:
        """Read bytes from target memory or raise MemoryAccessError."""
        if size < 0:
            raise ValueError("Read size cannot be negative")
        if size == 0:
            return b""
        handle = self.handle
        if address <= 0:
            raise MemoryAccessError(f"Invalid read address: 0x{address:X}")

        buf = bytearray(size)
        c_buf = (ctypes.c_ubyte * size).from_buffer(buf)
        bytes_read = win32.SIZE_T(0)
        ok = win32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(address),
            c_buf,
            size,
            ctypes.byref(bytes_read),
        )
        read_count = int(bytes_read.value)
        if ok and read_count == size:
            return bytes(buf)
        if allow_partial and read_count > 0:
            return bytes(buf[:read_count])

        err = ctypes.get_last_error()
        raise MemoryAccessError(
            f"ReadProcessMemory failed at 0x{address:X} ({size} bytes, read {read_count}): "
            f"{win32.format_win32_error(err)}"
        )

    def write_bytes(self, address: int, data: bytes | bytearray) -> int:
        """Write raw bytes to target memory via WriteProcessMemory."""
        handle = self.handle
        if not self.can_write:
            raise MemoryAccessError(
                f"Process {self.process_name} (PID {self.pid}) was opened read-only"
            )
        if not data:
            return 0
        if address <= 0:
            raise MemoryAccessError(f"Invalid write address: 0x{address:X}")

        raw = bytes(data)
        c_buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
        bytes_written = win32.SIZE_T(0)
        ok = win32.WriteProcessMemory(
            handle,
            ctypes.c_void_p(address),
            c_buf,
            len(raw),
            ctypes.byref(bytes_written),
        )
        written = int(bytes_written.value)
        if not ok or written != len(raw):
            err = ctypes.get_last_error()
            raise MemoryAccessError(
                f"WriteProcessMemory failed at 0x{address:X} ({len(raw)} bytes, wrote {written}): "
                f"{win32.format_win32_error(err)}"
            )
        return written

    def read_value(
        self,
        address: int,
        value_type: ValueType | str,
        *,
        length: int = 64,
    ) -> Any:
        """Read and decode a typed value from target memory."""
        vtype = parse_value_type(value_type)
        if vtype == ValueType.BYTES:
            return self.read_bytes(address, length)
        if vtype == ValueType.UTF8:
            raw = self.read_bytes(address, length, allow_partial=True)
            return unpack_value(raw, vtype)
        if vtype == ValueType.UTF16:
            raw = self.read_bytes(address, length * 2, allow_partial=True)
            return unpack_value(raw, vtype)
        from betche_core.types import VALUE_TYPE_SPECS

        spec = VALUE_TYPE_SPECS[vtype]
        raw = self.read_bytes(address, spec.size)
        return unpack_value(raw, vtype)

    def write_value(
        self,
        address: int,
        value_type: ValueType | str,
        value: Any,
        *,
        null_terminate: bool = False,
    ) -> int:
        """Encode and write a typed value to target memory."""
        vtype = parse_value_type(value_type)
        raw = pack_value(value, vtype)
        if null_terminate:
            if vtype == ValueType.UTF8:
                raw += b"\x00"
            elif vtype == ValueType.UTF16:
                raw += b"\x00\x00"
        return self.write_bytes(address, raw)

    def read_pointer(self, address: int) -> int:
        """Read a target-native pointer (4 bytes for x86, 8 bytes for x64)."""
        raw = self.read_bytes(address, self.pointer_size)
        fmt = "<Q" if self.is_64bit else "<I"
        return int(struct.unpack(fmt, raw)[0])

    # -----------------------------------------------------------------------
    # Module, PE Export, and Symbol Resolution
    # -----------------------------------------------------------------------

    def get_modules(self, *, refresh: bool = False) -> list[ModuleInfo]:
        """Enumerate loaded PE modules in the attached process."""
        if self._modules_cache is not None and not refresh:
            return list(self._modules_cache)

        _ = self.handle  # validate open
        snap = win32.create_module_snapshot(self.pid)
        modules: list[ModuleInfo] = []
        entry = win32.MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(win32.MODULEENTRY32W)

        try:
            if win32.Module32FirstW(snap, ctypes.byref(entry)):
                while True:
                    base = int(entry.modBaseAddr or 0)
                    modules.append(
                        ModuleInfo(
                            name=entry.szModule,
                            base_address=base,
                            size=int(entry.modBaseSize),
                            exe_path=entry.szExePath,
                        )
                    )
                    if not win32.Module32NextW(snap, ctypes.byref(entry)):
                        break
        finally:
            win32.CloseHandle(snap)

        modules.sort(key=lambda m: m.base_address)
        self._modules_cache = modules
        if refresh:
            self._exports_cache.clear()
        return list(modules)

    def get_module(self, name: str) -> ModuleInfo | None:
        """Look up a loaded module by exact or case-insensitive name."""
        needle = name.strip().strip('"').strip("'").lower()
        for mod in self.get_modules():
            if mod.name.lower() == needle or os.path.basename(mod.exe_path).lower() == needle:
                return mod
        return None

    def find_module_for_address(self, address: int) -> ModuleInfo | None:
        """Return the loaded module containing address, if any."""
        for mod in self.get_modules():
            if mod.contains(address):
                return mod
        return None

    def get_module_exports(self, module: str | ModuleInfo) -> list[ExportInfo]:
        """Parse the in-memory PE Export Directory for a loaded module."""
        mod = self.get_module(module) if isinstance(module, str) else module
        if mod is None:
            raise SymbolResolutionError(f"Module not found: {module!r}")

        cache_key = f"{mod.name.lower()}@{mod.base_address:X}"
        if cache_key in self._exports_cache:
            return list(self._exports_cache[cache_key])

        dos_hdr = self.try_read_bytes(mod.base_address, 64)
        if not dos_hdr or len(dos_hdr) < 64 or dos_hdr[:2] != b"MZ":
            return []

        e_lfanew = struct.unpack_from("<I", dos_hdr, 0x3C)[0]
        if e_lfanew > 0x1000:
            return []

        nt_hdr = self.try_read_bytes(mod.base_address + e_lfanew, 264)
        if not nt_hdr or len(nt_hdr) < 28 or nt_hdr[:4] != b"PE\x00\x00":
            return []

        opt_magic = struct.unpack_from("<H", nt_hdr, 24)[0]
        if opt_magic == 0x020B:  # PE32+ (64-bit)
            data_dir_offset = 24 + 112
        elif opt_magic == 0x010B:  # PE32 (32-bit)
            data_dir_offset = 24 + 96
        else:
            return []

        if len(nt_hdr) < data_dir_offset + 8:
            return []

        export_rva, export_size = struct.unpack_from("<II", nt_hdr, data_dir_offset)
        if export_rva == 0 or export_size == 0:
            self._exports_cache[cache_key] = []
            return []

        exp_dir = self.try_read_bytes(mod.base_address + export_rva, 40)
        if not exp_dir or len(exp_dir) < 40:
            return []

        (
            _chars,
            _timestamp,
            _maj,
            _min,
            _name_rva,
            ordinal_base,
            num_functions,
            num_names,
            addr_funcs_rva,
            addr_names_rva,
            addr_ords_rva,
        ) = struct.unpack_from("<IIHHIIIIIII", exp_dir, 0)

        if num_functions == 0 or num_functions > 200_000 or num_names > 200_000:
            return []

        funcs_raw = self.try_read_bytes(mod.base_address + addr_funcs_rva, num_functions * 4)
        if not funcs_raw or len(funcs_raw) < num_functions * 4:
            return []
        func_rvas = struct.unpack(f"<{num_functions}I", funcs_raw)

        ordinal_to_name: dict[int, str] = {}
        if num_names > 0 and addr_names_rva and addr_ords_rva:
            names_raw = self.try_read_bytes(mod.base_address + addr_names_rva, num_names * 4)
            ords_raw = self.try_read_bytes(mod.base_address + addr_ords_rva, num_names * 2)
            if names_raw and ords_raw and len(names_raw) == num_names * 4 and len(ords_raw) == num_names * 2:
                name_rvas = struct.unpack(f"<{num_names}I", names_raw)
                name_ords = struct.unpack(f"<{num_names}H", ords_raw)
                # Read the entire export name string region in one coalesced read when bounded
                if name_rvas:
                    min_rva = min(name_rvas)
                    max_rva = max(name_rvas)
                    span = max_rva - min_rva + 256
                    if 0 < span <= 4 * 1024 * 1024:
                        str_blob = self.try_read_bytes(mod.base_address + min_rva, span, allow_partial=True) or b""
                    else:
                        str_blob = b""
                    for nrva, ord_idx in zip(name_rvas, name_ords):
                        if str_blob and min_rva <= nrva < min_rva + len(str_blob):
                            rel = nrva - min_rva
                            end = str_blob.find(b"\x00", rel)
                            raw_name = str_blob[rel:end] if end != -1 else str_blob[rel : rel + 256]
                        else:
                            raw_name = (self.try_read_bytes(mod.base_address + nrva, 256, allow_partial=True) or b"").split(b"\x00", 1)[0]
                        ordinal_to_name[ord_idx] = raw_name.decode("ascii", errors="replace")

        exports: list[ExportInfo] = []
        export_end_rva = export_rva + export_size
        for idx, func_rva in enumerate(func_rvas):
            if func_rva == 0:
                continue
            ordinal = ordinal_base + idx
            name = ordinal_to_name.get(idx, f"Ordinal#{ordinal}")
            forwarded_to: str | None = None
            if export_rva <= func_rva < export_end_rva:
                fwd_raw = self.try_read_bytes(mod.base_address + func_rva, 128, allow_partial=True) or b""
                forwarded_to = fwd_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            exports.append(
                ExportInfo(
                    module_name=mod.name,
                    name=name,
                    ordinal=ordinal,
                    address=mod.base_address + func_rva,
                    rva=func_rva,
                    forwarded_to=forwarded_to,
                )
            )

        self._exports_cache[cache_key] = exports
        return list(exports)

    def format_address(self, address: int) -> str:
        """Format an address with module+offset if inside a loaded module."""
        mod = self.find_module_for_address(address)
        if mod is not None:
            return f"{mod.name}+0x{address - mod.base_address:X}"
        return f"0x{address:X}"

    def resolve_symbol(self, expr: str, *, default_hex: bool = True) -> int:
        """Resolve an address expression: hex, 'mod+0x10', or 'mod.dll!Export+0x4'."""
        text = expr.strip()
        if not text:
            raise SymbolResolutionError("Empty address expression")

        # Separate trailing +/- offset if present
        offset = 0
        base_part = text
        for sep in ("+", "-"):
            idx = text.rfind(sep)
            if idx > 0 and text[idx - 1] != "!":
                candidate_off = text[idx:].strip()
                try:
                    offset = int(candidate_off, 0)
                    base_part = text[:idx].strip()
                    break
                except ValueError:
                    pass

        if "!" in base_part:
            mod_name, sym_name = base_part.split("!", 1)
            mod = self.get_module(mod_name)
            if mod is None:
                raise SymbolResolutionError(f"Module not found: {mod_name!r}")
            sym_lower = sym_name.strip().lower()
            for exp in self.get_module_exports(mod):
                if exp.name.lower() == sym_lower:
                    return exp.address + offset
            raise SymbolResolutionError(f"Export {sym_name!r} not found in {mod.name}")

        cleaned = base_part.strip().strip('"').strip("'")
        mod = self.get_module(cleaned)
        if mod is not None:
            return mod.base_address + offset

        try:
            if cleaned.lower().startswith("0x"):
                return int(cleaned, 16) + offset
            if default_hex or any(c in cleaned.lower() for c in "abcdef"):
                return int(cleaned, 16) + offset
            return int(cleaned, 0) + offset
        except ValueError as exc:
            raise SymbolResolutionError(f"Cannot resolve address/symbol: {expr!r}") from exc
