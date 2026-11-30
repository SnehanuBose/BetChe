"""Documented Windows API (Win32) ctypes bindings for process inspection.

Uses only standard user-mode debugging/inspection APIs from kernel32.dll:
OpenProcess, CloseHandle, VirtualQueryEx, ReadProcessMemory, WriteProcessMemory,
CreateToolhelp32Snapshot, GetNativeSystemInfo, QueryFullProcessImageNameW,
and IsWow64Process2 / IsWow64Process.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import time

# ---------------------------------------------------------------------------
# Win32 Constants
# ---------------------------------------------------------------------------

PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

PROCESS_RW_ACCESS = (
    PROCESS_QUERY_INFORMATION
    | PROCESS_VM_READ
    | PROCESS_VM_WRITE
    | PROCESS_VM_OPERATION
)
PROCESS_RO_ACCESS = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ

TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

ERROR_ACCESS_DENIED = 5
ERROR_INVALID_HANDLE = 6
ERROR_BAD_LENGTH = 24
ERROR_NO_MORE_FILES = 18
ERROR_PARTIAL_COPY = 299

IMAGE_FILE_MACHINE_UNKNOWN = 0x0000
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
MAX_PATH = 260
MAX_MODULE_NAME32 = 255

# ---------------------------------------------------------------------------
# Win32 Structures (64-bit safe)
# ---------------------------------------------------------------------------

ULONG_PTR = ctypes.c_size_t
SIZE_T = ctypes.c_size_t


class SYSTEM_INFO(ctypes.Structure):
    _fields_ = [
        ("wProcessorArchitecture", wintypes.WORD),
        ("wReserved", wintypes.WORD),
        ("dwPageSize", wintypes.DWORD),
        ("lpMinimumApplicationAddress", ctypes.c_void_p),
        ("lpMaximumApplicationAddress", ctypes.c_void_p),
        ("dwActiveProcessorMask", ULONG_PTR),
        ("dwNumberOfProcessors", wintypes.DWORD),
        ("dwProcessorType", wintypes.DWORD),
        ("dwAllocationGranularity", wintypes.DWORD),
        ("wProcessorLevel", wintypes.WORD),
        ("wProcessorRevision", wintypes.WORD),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wintypes.DWORD),
        ("__alignment1", wintypes.DWORD),
        ("RegionSize", ctypes.c_uint64),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__alignment2", wintypes.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ULONG_PTR),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * MAX_PATH),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * (MAX_MODULE_NAME32 + 1)),
        ("szExePath", wintypes.WCHAR * MAX_PATH),
    ]


# ---------------------------------------------------------------------------
# kernel32.dll Bindings (use_last_error=True prevents thread races)
# ---------------------------------------------------------------------------

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
OpenProcess.restype = wintypes.HANDLE

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

GetNativeSystemInfo = kernel32.GetNativeSystemInfo
GetNativeSystemInfo.argtypes = [ctypes.POINTER(SYSTEM_INFO)]
GetNativeSystemInfo.restype = None

VirtualQueryEx = kernel32.VirtualQueryEx
VirtualQueryEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    SIZE_T,
]
VirtualQueryEx.restype = SIZE_T

ReadProcessMemory = kernel32.ReadProcessMemory
ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
ReadProcessMemory.restype = wintypes.BOOL

WriteProcessMemory = kernel32.WriteProcessMemory
WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
WriteProcessMemory.restype = wintypes.BOOL

CreateToolhelp32Snapshot = kernel32.CreateToolhelp32Snapshot
CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
CreateToolhelp32Snapshot.restype = wintypes.HANDLE

Process32FirstW = kernel32.Process32FirstW
Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
Process32FirstW.restype = wintypes.BOOL

Process32NextW = kernel32.Process32NextW
Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
Process32NextW.restype = wintypes.BOOL

Module32FirstW = kernel32.Module32FirstW
Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
Module32FirstW.restype = wintypes.BOOL

Module32NextW = kernel32.Module32NextW
Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
Module32NextW.restype = wintypes.BOOL

QueryFullProcessImageNameW = kernel32.QueryFullProcessImageNameW
QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
QueryFullProcessImageNameW.restype = wintypes.BOOL

IsWow64Process = kernel32.IsWow64Process
IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
IsWow64Process.restype = wintypes.BOOL

_IsWow64Process2 = getattr(kernel32, "IsWow64Process2", None)
if _IsWow64Process2 is not None:
    _IsWow64Process2.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.USHORT),
        ctypes.POINTER(wintypes.USHORT),
    ]
    _IsWow64Process2.restype = wintypes.BOOL

GetExitCodeProcess = kernel32.GetExitCodeProcess
GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
GetExitCodeProcess.restype = wintypes.BOOL

STILL_ACTIVE = 259


def get_system_address_bounds() -> tuple[int, int, int]:
    """Return (min_address, max_address, page_size) for user-mode virtual space."""
    si = SYSTEM_INFO()
    GetNativeSystemInfo(ctypes.byref(si))
    min_addr = int(si.lpMinimumApplicationAddress or 0x10000)
    max_addr = int(si.lpMaximumApplicationAddress or 0x7FFFFFFEFFFF)
    page_size = int(si.dwPageSize or 4096)
    return min_addr, max_addr, page_size


def format_win32_error(err_code: int) -> str:
    """Format a Windows error code into a readable message."""
    return f"Win32 error {err_code}: {ctypes.FormatError(err_code).strip()}"


def is_process_64bit(handle: int) -> bool:
    """Detect whether an open process handle represents a 64-bit target."""
    if _IsWow64Process2 is not None:
        proc_machine = wintypes.USHORT(0)
        native_machine = wintypes.USHORT(0)
        if _IsWow64Process2(handle, ctypes.byref(proc_machine), ctypes.byref(native_machine)):
            if proc_machine.value == IMAGE_FILE_MACHINE_UNKNOWN:
                return native_machine.value in (IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64)
            return proc_machine.value in (IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64)

    wow64 = wintypes.BOOL(False)
    if IsWow64Process(handle, ctypes.byref(wow64)):
        return not bool(wow64.value)
    return True


def query_process_image_path(handle: int) -> str:
    """Query the full executable path for an open process handle."""
    size = wintypes.DWORD(1024)
    buf = ctypes.create_unicode_buffer(size.value)
    if QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
        return buf.value
    return ""


def is_process_alive(handle: int) -> bool:
    """Return True if the process referenced by handle is still running."""
    if not handle:
        return False
    code = wintypes.DWORD(0)
    if not GetExitCodeProcess(handle, ctypes.byref(code)):
        return False
    return code.value == STILL_ACTIVE


def create_module_snapshot(pid: int, retries: int = 8) -> int:
    """Create a Toolhelp32 module snapshot, retrying on transient ERROR_BAD_LENGTH."""
    flags = TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32
    for attempt in range(retries):
        snap = CreateToolhelp32Snapshot(flags, pid)
        if snap and snap != INVALID_HANDLE_VALUE:
            return int(snap)
        err = ctypes.get_last_error()
        if err == ERROR_BAD_LENGTH and attempt < retries - 1:
            time.sleep(0.01)
            continue
        raise OSError(err, format_win32_error(err))
    raise OSError(ERROR_BAD_LENGTH, format_win32_error(ERROR_BAD_LENGTH))
