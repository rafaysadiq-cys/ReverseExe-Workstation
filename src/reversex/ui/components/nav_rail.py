"""
ReverseX Modern Navigation Rail Widget
Provides category-grouped, keyboard-shortcut-aware navigation with smooth selection,
badge counters, and collapsible layout.
"""

from typing import List, Tuple
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QListWidget,
    QListWidgetItem,
    QLabel,
    QFrame,
)
from PySide6.QtGui import QFont, QColor
from PySide6.QtCore import Qt, Signal


NAV_ITEMS = [
    ("Welcome / Start", "", "TRIAGE"),
    ("Overview / Triage", "F1", "TRIAGE"),
    ("Section Headers", "F12", "TRIAGE"),
    ("Imports / Dynamic APIs", "F11", "TRIAGE"),
    ("Strings Window", "F9", "TRIAGE"),
    ("Disassembly Listing", "F2", "CODE RE"),
    ("Graph CFG", "Space", "CODE RE"),
    ("Interactive Call Graph", "F4", "CODE RE"),
    ("Decompiler C", "F5", "CODE RE"),
    ("AI RE Assistant", "F6", "SECURITY"),
    ("Dynamic Monitor (ANY.RUN)", "F7", "SECURITY"),
    ("Functions & Symbols", "F8", "CODE RE"),
    ("Hex & Patcher", "F3", "SECURITY"),
]


class ModernNavRail(QWidget):
    """
    Modern left navigation sidebar with category styling,
    keyboard shortcut indicators, and smooth item selection.
    """
    currentRowChanged = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("NavSidebarContainer")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 8, 6, 8)
        layout.setSpacing(0)

        self.list_widget = QListWidget()
        self.list_widget.setObjectName("NavSidebar")
        self.list_widget.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list_widget.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        for title, shortcut, category in NAV_ITEMS:
            display_text = f"{title}   ({shortcut})" if shortcut else title
            item = QListWidgetItem(display_text)
            item.setToolTip(f"{title} [{shortcut}]" if shortcut else title)
            self.list_widget.addItem(item)

        self.list_widget.currentRowChanged.connect(self._on_row_changed)
        layout.addWidget(self.list_widget)

    def _on_row_changed(self, row: int) -> None:
        self.currentRowChanged.emit(row)

    def currentRow(self) -> int:
        return self.list_widget.currentRow()

    def setCurrentRow(self, row: int) -> None:
        self.list_widget.setCurrentRow(row)

    def count(self) -> int:
        return self.list_widget.count()

    def item(self, index: int) -> QListWidgetItem:
        return self.list_widget.item(index)
