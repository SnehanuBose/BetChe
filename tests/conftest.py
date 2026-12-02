"""Shared pytest fixtures for BetChe SDK and integration tests."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DUMMY_PY = REPO_ROOT / "targets" / "dummy_target.py"
DUMMY_C = REPO_ROOT / "targets" / "dummy_target.c"


@dataclass
class TargetController:
    """Drives a running JSON-protocol dummy target subprocess."""

    proc: subprocess.Popen[str]
    ready_info: dict[str, Any]

    @property
    def pid(self) -> int:
        return int(self.ready_info["pid"])

    def command(self, line: str) -> dict[str, Any]:
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        raw = self.proc.stdout.readline()
        if not raw:
            raise RuntimeError("Dummy target closed stdout unexpectedly")
        return json.loads(raw)

    def status(self) -> dict[str, Any]:
        return self.command("status")

    def close(self) -> None:
        if self.proc.poll() is None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.write("quit\n")
                    self.proc.stdin.flush()
                self.proc.wait(timeout=3)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=3)


def spawn_python_target() -> TargetController:
    proc = subprocess.Popen(
        [sys.executable, str(DUMMY_PY), "--json-ready"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdout is not None
    raw = proc.stdout.readline()
    if not raw:
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"Dummy python target failed to start: {err}")
    info = json.loads(raw)
    return TargetController(proc=proc, ready_info=info)


def find_gcc() -> str | None:
    candidates = [
        shutil.which("gcc"),
        r"C:\MinGW\bin\gcc.exe",
    ]
    for c in candidates:
        if c and Path(c).exists():
            return str(c)
    return None


@pytest.fixture
def python_target():
    ctrl = spawn_python_target()
    try:
        yield ctrl
    finally:
        ctrl.close()


@pytest.fixture
def native_target(tmp_path: Path):
    gcc = find_gcc()
    if not gcc:
        pytest.skip("No C compiler (gcc) found for native PE target test")

    exe_path = tmp_path / "dummy_target_native.exe"
    env = os.environ.copy()
    env["PATH"] = str(Path(gcc).parent) + os.pathsep + env.get("PATH", "")
    build = subprocess.run(
        [gcc, "-O2", "-static-libgcc", str(DUMMY_C), "-o", str(exe_path)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if build.returncode != 0:
        pytest.fail(
            f"Failed to compile dummy_target.c (rc={build.returncode}): "
            f"{build.stderr}\n{build.stdout}"
        )

    proc = subprocess.Popen(
        [str(exe_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env,
    )
    assert proc.stdout is not None
    raw = proc.stdout.readline()
    if not raw:
        err = proc.stderr.read() if proc.stderr else ""
        proc.kill()
        raise RuntimeError(f"Native target failed to start: {err}")
    # Brief pause so Win32 loader finishes initializing module list before snapshot
    time.sleep(0.05)
    ctrl = TargetController(proc=proc, ready_info=json.loads(raw))
    try:
        yield ctrl, exe_path
    finally:
        ctrl.close()
