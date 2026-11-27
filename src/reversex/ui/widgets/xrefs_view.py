"""
ReverseX Cross-References (Xrefs) Explorer Widget
Presents cross-references (Xrefs To and Xrefs From) for symbols, functions, and data.
"""

from typing import List, Dict, Any
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QLabel,
)
from PySide6.QtGui import QColor, QFont
from PySide6.QtCore import Signal


class XrefsViewWidget(QWidget):
    xref_navigated = Signal(int)  # Emits target virtual address to jump to

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        self.lbl_title = QLabel("Cross-References (Xrefs To / From)")
        self.lbl_title.setStyleSheet("color: #D3DAD9; font-weight: bold; font-size: 11px; border: none; background: transparent;")
        layout.addWidget(self.lbl_title)

        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels([
            "Direction",
            "Address",
            "Type",
            "Instruction / Context",
        ])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.itemDoubleClicked.connect(self._on_row_double_clicked)

        layout.addWidget(self.table)

    def display_xrefs(self, target_label: str, xrefs: List[Dict[str, Any]]) -> None:
        self.lbl_title.setText(f"Xrefs for: {target_label} ({len(xrefs)} references)")
        self.table.setRowCount(len(xrefs))

        for row, x in enumerate(xrefs):
            # Direction / Origin
            self.table.setItem(row, 0, QTableWidgetItem("Xref To"))

            # Address
            addr_str = x.get("source_hex", f"0x{x.get('source_address', 0):08X}")
            item_addr = QTableWidgetItem(addr_str)
            item_addr.setForeground(QColor("#9FA8A7"))
            item_addr.setFont(QFont("Consolas", 10))
            self.table.setItem(row, 1, item_addr)

            # Type
            xtype = x.get("type", "REF")
            item_type = QTableWidgetItem(xtype)
            if xtype == "CALL":
                item_type.setForeground(QColor("#D3DAD9"))
                item_type.setBackground(QColor("#715A5A"))
            elif xtype == "JUMP":
                item_type.setForeground(QColor("#D3DAD9"))
            else:
                item_type.setForeground(QColor("#9FA8A7"))
            self.table.setItem(row, 2, item_type)

            # Context
            self.table.setItem(row, 3, QTableWidgetItem(x.get("instruction", "")))

    def _on_row_double_clicked(self, item: QTableWidgetItem) -> None:
        row = item.row()
        addr_text = self.table.item(row, 1).text()
        try:
            addr = int(addr_text, 16)
            self.xref_navigated.emit(addr)
        except ValueError:
            pass
