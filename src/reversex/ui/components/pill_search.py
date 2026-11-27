"""
From Uiverse.io by ahmedyasserdev - https://uiverse.io/ahmedyasserdev/funny-treefrog-48
MIT License, Copyright (c) ahmedyasserdev

Adapted for ReverseX PySide6 Workstation:
Pill-shaped search field with clear icon action, smooth rounded border,
and focus highlight matching palette:
- Base Background: #44444E
- Active Border: #715A5A
- High-Contrast Text: #D3DAD9
"""

from PySide6.QtWidgets import QLineEdit
from PySide6.QtCore import Qt


class PillSearchInput(QLineEdit):
    """
    Pill-shaped search field with embedded clear action and rounded geometry.
    """
    def __init__(self, placeholder: str = "Search...", parent=None):
        super().__init__(parent)
        self.setPlaceholderText(placeholder)
        self.setClearButtonEnabled(True)
        self.setFixedHeight(32)
        self.setStyleSheet("""
            QLineEdit {
                background-color: #44444E;
                color: #D3DAD9;
                font-size: 11px;
                font-family: "Segoe UI", -apple-system, sans-serif;
                border: 1px solid #565664;
                border-radius: 16px;
                padding: 4px 14px;
                selection-background-color: #715A5A;
                selection-color: #FFFFFF;
            }
            QLineEdit:hover {
                border-color: #6E6E7C;
            }
            QLineEdit:focus {
                border: 1.5px solid #715A5A;
                background-color: #3F3F48;
            }
        """)
