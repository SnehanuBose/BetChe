"""Built-in Python scripting engine exposing live BetChe SDK objects and helpers."""

from __future__ import annotations

import ast
import contextlib
from dataclasses import dataclass
import io
import threading
import traceback
from typing import Any

import betche_core
from betche_core.disasm import Disassembler
from betche_core.pointer import PointerScanner, resolve_pointer_chain
from betche_core.process import ProcessSession, enumerate_processes
from betche_core.scanner import MemoryScanner, ScanSession
from betche_core.types import (
    PointerChain,
    ScanMode,
    ScanOptions,
    ValueType,
    parse_value_type,
)
from betche_core.watchlist import FreezeManager, Watchlist


@dataclass(frozen=True, slots=True)
class ScriptExecutionResult:
    """Output and status returned from executing a Python snippet."""

    success: bool
    stdout: str
    stderr: str
    result: Any = None
    error: str | None = None


class ScriptingEngine:
    """Persistent Python REPL/script runner bound to the current debugging context."""

    def __init__(
        self,
        *,
        session: ProcessSession | None = None,
        watchlist: Watchlist | None = None,
        freeze_manager: FreezeManager | None = None,
        scanner: ScanSession | None = None,
        disassembler: Disassembler | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.session = session
        self.watchlist = watchlist if watchlist is not None else Watchlist()
        self.freeze_manager = (
            freeze_manager if freeze_manager is not None else FreezeManager(self.watchlist)
        )
        self.scanner = scanner
        self.disassembler = disassembler
        self.namespace: dict[str, Any] = {}
        self._init_namespace()

    def _init_namespace(self) -> None:
        self.namespace.update(
            {
                "betche": betche_core,
                "betche_core": betche_core,
                "ValueType": ValueType,
                "ScanMode": ScanMode,
                "ScanOptions": ScanOptions,
                "PointerChain": PointerChain,
                "PointerScanner": PointerScanner,
                "MemoryScanner": MemoryScanner,
                "enumerate_processes": enumerate_processes,
                "resolve_pointer_chain": resolve_pointer_chain,
                "read": self._helper_read,
                "write": self._helper_write,
                "resolve": self._helper_resolve,
                "scan": self._helper_scan,
                "next_scan": self._helper_next_scan,
                "results": self._helper_results,
                "watch": self._helper_watch,
                "disasm": self._helper_disasm,
                "modules": self._helper_modules,
                "exports": self._helper_exports,
            }
        )
        self._sync_bound_objects()

    def _sync_bound_objects(self) -> None:
        self.namespace["session"] = self.session
        self.namespace["watchlist"] = self.watchlist
        self.namespace["freeze_manager"] = self.freeze_manager
        self.namespace["scanner"] = self.scanner
        self.namespace["disassembler"] = self.disassembler

    def bind_context(
        self,
        *,
        session: ProcessSession | None = None,
        watchlist: Watchlist | None = None,
        freeze_manager: FreezeManager | None = None,
        scanner: ScanSession | None = None,
        disassembler: Disassembler | None = None,
    ) -> None:
        with self._lock:
            self.session = session
            if watchlist is not None:
                self.watchlist = watchlist
            if freeze_manager is not None:
                self.freeze_manager = freeze_manager
            self.scanner = scanner
            self.disassembler = disassembler or (
                Disassembler(session) if session is not None and session.is_open else None
            )
            self._sync_bound_objects()

    def _require_session(self) -> ProcessSession:
        if self.session is None or not self.session.is_open:
            raise RuntimeError("No active process session attached")
        return self.session

    def _helper_resolve(self, expr: int | str) -> int:
        if isinstance(expr, int):
            return expr
        return self._require_session().resolve_symbol(expr)

    def _helper_read(
        self,
        addr: int | str,
        value_type: ValueType | str = ValueType.INT32,
        *,
        length: int = 64,
    ) -> Any:
        sess = self._require_session()
        resolved = self._helper_resolve(addr)
        return sess.read_value(resolved, parse_value_type(value_type), length=length)

    def _helper_write(
        self,
        addr: int | str,
        value: Any,
        value_type: ValueType | str = ValueType.INT32,
    ) -> int:
        sess = self._require_session()
        resolved = self._helper_resolve(addr)
        vtype = parse_value_type(value_type)
        null_term = vtype in (ValueType.UTF8, ValueType.UTF16)
        return sess.write_value(resolved, vtype, value, null_terminate=null_term)

    def _helper_scan(
        self,
        value: Any = None,
        value_type: ValueType | str = ValueType.INT32,
        mode: ScanMode | str = ScanMode.EXACT,
        *,
        max_value: Any = None,
        alignment: int | None = None,
        writable_only: bool = True,
    ) -> int:
        sess = self._require_session()
        opts = ScanOptions(alignment=alignment, writable_only=writable_only)
        self.scanner = ScanSession(sess, parse_value_type(value_type), options=opts)
        self.namespace["scanner"] = self.scanner
        return self.scanner.first_scan(value, mode=mode, max_value=max_value)

    def _helper_next_scan(
        self,
        value: Any = None,
        mode: ScanMode | str = ScanMode.EXACT,
        *,
        max_value: Any = None,
    ) -> int:
        if self.scanner is None or not self.scanner.has_scanned:
            raise RuntimeError("No active scan session; call scan(...) first")
        return self.scanner.next_scan(value, mode=mode, max_value=max_value)

    def _helper_results(self, limit: int = 50, *, refresh: bool = True) -> list[Any]:
        if self.scanner is None:
            return []
        return self.scanner.get_results(limit=limit, refresh_live=refresh)

    def _helper_watch(
        self,
        addr: int | str | PointerChain,
        value_type: ValueType | str = ValueType.INT32,
        label: str = "Script Watch",
        *,
        freeze: bool = False,
        freeze_value: Any = None,
    ) -> Any:
        vtype = parse_value_type(value_type)
        if isinstance(addr, PointerChain):
            entry = self.watchlist.add_pointer(
                addr, vtype, label=label, frozen=freeze, freeze_value=freeze_value
            )
        else:
            resolved = self._helper_resolve(addr)
            entry = self.watchlist.add_address(
                resolved, vtype, label=label, frozen=freeze, freeze_value=freeze_value
            )
        if freeze and freeze_value is None and self.session is not None and self.session.is_open:
            self.watchlist.set_frozen(entry.entry_id, True, session=self.session)
        return entry

    def _helper_disasm(self, addr: int | str, count: int = 20) -> list[Any]:
        sess = self._require_session()
        if self.disassembler is None:
            self.disassembler = Disassembler(sess)
            self.namespace["disassembler"] = self.disassembler
        return self.disassembler.disassemble(addr, byte_count=max(64, count * 15), max_instructions=count)

    def _helper_modules(self) -> list[Any]:
        return self._require_session().get_modules()

    def _helper_exports(self, module_name: str) -> list[Any]:
        return self._require_session().get_module_exports(module_name)

    def run(self, code: str) -> ScriptExecutionResult:
        """Execute a Python snippet or expression inside the persistent namespace."""
        with self._lock:
            self._sync_bound_objects()
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            result_val: Any = None

            try:
                tree = ast.parse(code, filename="<betche-console>", mode="exec")
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    if tree.body and isinstance(tree.body[-1], ast.Expr):
                        prefix = ast.Module(body=tree.body[:-1], type_ignores=[])
                        if prefix.body:
                            exec(compile(prefix, "<betche-console>", "exec"), self.namespace)
                        expr = ast.Expression(body=tree.body[-1].value)
                        result_val = eval(compile(expr, "<betche-console>", "eval"), self.namespace)
                        if result_val is not None:
                            print(repr(result_val))
                    else:
                        exec(compile(tree, "<betche-console>", "exec"), self.namespace)
                return ScriptExecutionResult(
                    success=True,
                    stdout=out_buf.getvalue(),
                    stderr=err_buf.getvalue(),
                    result=result_val,
                )
            except Exception:
                tb = traceback.format_exc()
                return ScriptExecutionResult(
                    success=False,
                    stdout=out_buf.getvalue(),
                    stderr=err_buf.getvalue() + tb,
                    result=None,
                    error=tb,
                )
