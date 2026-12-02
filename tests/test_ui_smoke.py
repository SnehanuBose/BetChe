"""Headless PySide6 UI verification tests for BetChe dark-mode desktop app."""

from __future__ import annotations

import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication
import pytest

from betche_ui.app import create_app
from betche_ui.models import WatchlistModel
from betche_ui.widgets.process_dialog import ProcessPickerDialog


@pytest.fixture(scope="module")
def qt_app():
    app = QApplication.instance()
    if app is None:
        app = QApplication(["betche-test"])
    yield app


def _wait_until(predicate, *, timeout_s: float = 10.0) -> None:
    app = QApplication.instance()
    assert app is not None
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        app.processEvents()
        if predicate():
            return
        time.sleep(0.02)
    raise TimeoutError("Timed out waiting for Qt async condition")


def test_process_picker_filters_live_target(qt_app, python_target):
    dlg = ProcessPickerDialog()
    try:
        dlg.search_edit.setText(str(python_target.pid))
        assert dlg.table.rowCount() >= 1
        found_pids = {int(dlg.table.item(r, 0).text()) for r in range(dlg.table.rowCount())}
        assert python_target.pid in found_pids
        dlg._accept_selected()
        assert dlg.selected_process is not None
        assert dlg.selected_process.pid == python_target.pid
    finally:
        dlg.close()


def test_ui_full_scan_watchlist_freeze_json_inspector_console(qt_app, python_target, tmp_path):
    _app, window = create_app(["betche-test"])
    window.show()
    try:
        info = python_target.ready_info
        player_addr = int(info["player_addr"])
        root_world_slot = int(info["root_addr"]) + info["offsets"]["world_ptr"]
        health_addr = player_addr + info["offsets"]["health"]

        assert window.attach_to_pid(python_target.pid, name="dummy_target.py")
        assert window.session is not None
        assert "PID" in window.process_badge.text()

        # 1. Scan Panel: narrow address range -> First Scan 100 -> damage 25 -> Next Scan 75
        sp = window.scan_panel
        sp.start_addr_edit.setText(f"0x{player_addr:X}")
        sp.end_addr_edit.setText(f"0x{player_addr + 4096:X}")
        sp.value_edit.setText("100")

        done_flag = [False]
        sp.scanCompleted.connect(lambda _cnt: done_flag.__setitem__(0, True))
        sp.first_scan_btn.click()
        _wait_until(lambda: done_flag[0])
        assert sp.results_model.rowCount() >= 2

        python_target.command("damage 25")
        done_flag[0] = False
        sp.value_edit.setText("75")
        sp.next_scan_btn.click()
        _wait_until(lambda: done_flag[0])
        assert sp.results_model.rowCount() == 1
        item = sp.results_model.item_at(0)
        assert item is not None
        assert item.address == health_addr

        # 2. Add to Watchlist, inline edit value, freeze value, save & reload JSON
        sp._on_row_double_clicked(sp.results_model.index(0, 0))
        wp = window.watchlist_panel
        assert wp.model.rowCount() == 1

        assert wp.model.setData(
            wp.model.index(0, WatchlistModel.COL_LABEL), "Player HP", Qt.ItemDataRole.EditRole
        )
        assert wp.model.setData(
            wp.model.index(0, WatchlistModel.COL_VALUE), "888", Qt.ItemDataRole.EditRole
        )
        assert python_target.status()["values"]["health"] == 888

        assert wp.model.setData(
            wp.model.index(0, WatchlistModel.COL_FREEZE),
            Qt.CheckState.Checked,
            Qt.ItemDataRole.CheckStateRole,
        )
        python_target.command("damage 40")
        _wait_until(lambda: python_target.status()["values"]["health"] == 888, timeout_s=3.0)

        json_file = tmp_path / "ui_watchlist.json"
        wp.save_to_path(str(json_file))
        wp.clear_all()
        assert wp.model.rowCount() == 0
        wp.load_from_path(str(json_file))
        assert wp.model.rowCount() == 1
        assert wp.model.entry_at(0).label == "Player HP"

        # 3. Pointer Panel discovery via UI
        pp = window.pointer_panel
        pp.set_target_address(health_addr)
        pp.custom_root_edit.setText(f"0x{root_world_slot:X}")
        pp.scan_btn.click()
        _wait_until(lambda: pp._worker is not None and not pp._worker.isRunning())
        assert pp.table.rowCount() >= 1
        pp.table.selectRow(0)
        pp._add_selected()
        assert wp.model.rowCount() == 2

        # 4. Inspector Panel: Modules + Capstone disassembly + Hex dump
        ip = window.inspector_panel
        assert ip.mod_table.rowCount() > 0
        ip.inspect_address("kernel32.dll!GetCurrentProcessId")
        assert ip.disasm_table.rowCount() > 0
        assert "0x" in ip.hex_view.toPlainText()

        # 5. Python Script Console
        sc = window.script_panel
        sc.editor.setPlainText(
            f"val = read(0x{health_addr:X}, 'int32')\nprint('SCRIPT_HP=' + str(val))\nval"
        )
        sc.run_script()
        out_text = sc.output_edit.toPlainText()
        assert "SCRIPT_HP=888" in out_text

        window.detach_process()
        assert window.session is None
    finally:
        window.close()
        qt_app.processEvents()


def test_ui_large_64bit_progress_and_signals_no_overflow(qt_app, capsys):
    """Regression test: >2 GiB byte counts and 64-bit addresses must never overflow Shiboken signals."""
    import threading
    import warnings
    from betche_core import ScanMode
    from betche_ui.widgets.pointer_panel import _PointerWorker
    from betche_ui.widgets.scan_panel import _ScanWorker

    _app, window = create_app(["betche-test"])
    try:
        sp = window.scan_panel
        pp = window.pointer_panel
        wp = window.watchlist_panel

        scan_worker = _ScanWorker(
            None,  # type: ignore[arg-type]
            is_first=True,
            value=100,
            max_value=None,
            mode=ScanMode.EXACT,
            cancel_event=threading.Event(),
        )
        ptr_worker = _PointerWorker(
            None,  # type: ignore[arg-type]
            0x7FF600123456,
            max_depth=3,
            max_offset=0x1000,
            alignment=8,
            only_static_roots=True,
            custom_roots=None,
            cancel_event=threading.Event(),
        )

        big_done = 11_099_496_448
        big_total = 11_112_079_360
        addr_64 = 0x7FF600123456

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            scan_worker.progressChanged.connect(sp._on_progress)
            ptr_worker.progressChanged.connect(pp._on_progress)

            scan_worker._on_progress(big_done, big_total)
            ptr_worker._on_progress(big_done, big_total)
            qt_app.processEvents()

            assert sp.progress_bar.value() == 99
            assert "GiB" in sp.scan_info_label.text()
            assert pp.progress.value() == 99

            # Test all 64-bit address / large count signals across panels
            sp.pointerScanRequested.emit(addr_64)
            assert pp.target_edit.text().upper() == f"0X{addr_64:X}"

            sp.disassembleRequested.emit(addr_64)
            assert window.inspector_panel.addr_edit.text().upper() == f"0X{addr_64:X}"

            sp.hexDumpRequested.emit(addr_64)
            sp.scanCompleted.emit(3_000_000_000)

            wp.pointerScanRequested.emit(addr_64)
            wp.disassembleRequested.emit(addr_64)
            qt_app.processEvents()

        captured = capsys.readouterr()
        assert "OverflowError" not in captured.err
        assert "libshiboken" not in captured.err
        assert not [w for w in caught if "Overflow" in str(w.message)]
    finally:
        window.close()
        qt_app.processEvents()


def test_app_smoke_test_flag(qt_app):
    from betche_ui.app import main

    assert main(["betche", "--smoke-test"]) == 0
