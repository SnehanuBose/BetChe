"""Application launcher for the BetChe dark-mode desktop UI."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from betche_ui.main_window import MainWindow
from betche_ui.theme import apply_dark_theme


def create_app(argv: list[str] | None = None) -> tuple[QApplication, MainWindow]:
    app = QApplication.instance()
    if app is None:
        app = QApplication(argv or sys.argv)
    assert isinstance(app, QApplication)
    apply_dark_theme(app)
    window = MainWindow()
    return app, window


def main() -> int:
    app, window = create_app(sys.argv)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
