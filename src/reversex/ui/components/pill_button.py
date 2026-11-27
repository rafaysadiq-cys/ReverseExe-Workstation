"""
From Uiverse.io by karthik092726122003 - https://uiverse.io/karthik092726122003/clever-crab-26
MIT License, Copyright (c) karthik092726122003
Inspired by Nielsen Norman Group outline pill button design (media_1795629069514_d25f7cf5.png).

Adapted for ReverseX PySide6 Workstation:
Pill-shaped outline button with clean letter-spaced typography, subtle outline border,
and smooth hover/pressed transitions matching palette:
- Base: #37353E
- Surface Hover: #44444E
- Accent Active: #715A5A
- High-Contrast Foreground: #D3DAD9
"""

from PySide6.QtWidgets import QPushButton
from PySide6.QtCore import Qt


class PillButton(QPushButton):
    """
    Minimalist outline pill button with rounded ends and clean typography.
    """
    def __init__(self, text: str = "", parent=None, is_primary: bool = False):
        super().__init__(text, parent)
        self.is_primary = is_primary
        self.setFixedHeight(34)
        self.setCursor(Qt.PointingHandCursor)
        self._apply_style()

    def set_primary(self, primary: bool) -> None:
        self.is_primary = primary
        self._apply_style()

    def _apply_style(self) -> None:
        if self.is_primary:
            self.setStyleSheet("""
                QPushButton {
                    background-color: #715A5A;
                    color: #D3DAD9;
                    font-size: 11px;
                    font-weight: 600;
                    letter-spacing: 0.8px;
                    border: 1.5px solid #D3DAD9;
                    border-radius: 17px;
                    padding: 5px 22px;
                }
                QPushButton:hover {
                    background-color: #836969;
                    border-color: #FFFFFF;
                    color: #FFFFFF;
                }
                QPushButton:pressed {
                    background-color: #5A4747;
                    border-color: #A8B2B1;
                }
                QPushButton:disabled {
                    background-color: #44444E;
                    border-color: #555562;
                    color: #7A7A88;
                }
            """)
        else:
            self.setStyleSheet("""
                QPushButton {
                    background-color: transparent;
                    color: #D3DAD9;
                    font-size: 11px;
                    font-weight: 500;
                    letter-spacing: 0.6px;
                    border: 1.5px solid #565664;
                    border-radius: 17px;
                    padding: 5px 18px;
                }
                QPushButton:hover {
                    background-color: #44444E;
                    border-color: #D3DAD9;
                    color: #FFFFFF;
                }
                QPushButton:pressed {
                    background-color: #715A5A;
                    border-color: #715A5A;
                    color: #FFFFFF;
                }
                QPushButton:disabled {
                    border-color: #44444E;
                    color: #7A7A88;
                }
            """)
