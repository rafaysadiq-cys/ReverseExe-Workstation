"""
ReverseExe Binary Patcher & Modifications Widget
Provides assembly patching, NOP filling, jump inversion, and binary export
with a modern dark-themed patch dialog and live selected-offset sync.
"""

from typing import Optional
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QLabel,
    QFileDialog,
    QMessageBox,
    QFrame,
    QStackedWidget,
    QDialog,
    QLineEdit,
    QSpinBox,
    QPushButton,
)
from PySide6.QtGui import QColor, QFont
from PySide6.QtCore import Qt

from reversex.binary.patcher import BinaryPatcher
from reversex.ui.components.pill_button import PillButton


class _ModernPatchDialog(QDialog):
    """Dark-themed single-step patch dialog replacing plain QInputDialog."""

    def __init__(
        self,
        title: str,
        subtitle: str,
        default_offset: int,
        mode: str,  # "nop" | "invert" | "custom"
        parent=None,
    ):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(400)
        self.setStyleSheet("""
            QDialog {
                background-color: #37353E;
                color: #D3DAD9;
                border: 1px solid #565664;
            }
            QLabel {
                color: #D3DAD9;
                background: transparent;
                border: none;
            }
            QLineEdit, QSpinBox {
                background-color: #44444E;
                color: #FFFFFF;
                border: 1px solid #565664;
                border-radius: 6px;
                padding: 4px 10px;
                font-family: Consolas;
                font-size: 12px;
            }
            QLineEdit:focus, QSpinBox:focus {
                border-color: #D3DAD9;
            }
        """)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        lbl_t = QLabel(title)
        lbl_t.setStyleSheet("font-size: 15px; font-weight: 700; color: #FFFFFF;")
        lay.addWidget(lbl_t)

        lbl_s = QLabel(subtitle)
        lbl_s.setWordWrap(True)
        lbl_s.setStyleSheet("font-size: 11px; color: #9FA8A7;")
        lay.addWidget(lbl_s)

        lbl_off = QLabel("Target File Offset (Hex or Decimal)")
        lbl_off.setStyleSheet("font-size: 11px; font-weight: 600; color: #D3DAD9; margin-top: 4px;")
        lay.addWidget(lbl_off)

        self.txt_offset = QLineEdit(f"0x{default_offset:08X}")
        lay.addWidget(self.txt_offset)

        self.spin_count: Optional[QSpinBox] = None
        self.txt_hex: Optional[QLineEdit] = None

        if mode == "nop":
            lbl_cnt = QLabel("NOP Byte Count (0x90)")
            lbl_cnt.setStyleSheet("font-size: 11px; font-weight: 600; color: #D3DAD9;")
            lay.addWidget(lbl_cnt)

            step_row = QHBoxLayout()
            step_row.setSpacing(6)

            self.spin_count = QSpinBox()
            self.spin_count.setButtonSymbols(QSpinBox.NoButtons)
            self.spin_count.setFixedHeight(34)
            self.spin_count.setRange(1, 4096)
            self.spin_count.setValue(4)
            step_row.addWidget(self.spin_count, 1)

            step_btn_qss = """
                QPushButton {
                    background-color: #44444E;
                    color: #FFFFFF;
                    border: 1px solid #565664;
                    border-radius: 6px;
                    padding: 0px;
                    font-size: 15px;
                    font-weight: 700;
                }
                QPushButton:hover {
                    background-color: #715A5A;
                    border-color: #D3DAD9;
                }
                QPushButton:pressed {
                    background-color: #5A494C;
                }
            """
            btn_minus = QPushButton("-")
            btn_minus.setFixedSize(34, 34)
            btn_minus.setCursor(Qt.PointingHandCursor)
            btn_minus.setStyleSheet(step_btn_qss)
            btn_minus.clicked.connect(lambda: self.spin_count.setValue(max(1, self.spin_count.value() - 1)))
            step_row.addWidget(btn_minus)

            btn_plus = QPushButton("+")
            btn_plus.setFixedSize(34, 34)
            btn_plus.setCursor(Qt.PointingHandCursor)
            btn_plus.setStyleSheet(step_btn_qss)
            btn_plus.clicked.connect(lambda: self.spin_count.setValue(min(4096, self.spin_count.value() + 1)))
            step_row.addWidget(btn_plus)

            lay.addLayout(step_row)
        elif mode == "custom":
            lbl_hex = QLabel("Replacement Hex Bytes (e.g. 90 90 EB 04)")
            lbl_hex.setStyleSheet("font-size: 11px; font-weight: 600; color: #D3DAD9;")
            lay.addWidget(lbl_hex)
            self.txt_hex = QLineEdit()
            self.txt_hex.setPlaceholderText("e.g. 90 90 EB 04")
            lay.addWidget(self.txt_hex)

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 6, 0, 0)
        btn_row.addStretch()

        btn_cancel = PillButton("Cancel", self, is_primary=False)
        btn_cancel.setFixedHeight(30)
        btn_cancel.clicked.connect(self.reject)
        btn_row.addWidget(btn_cancel)

        btn_apply = PillButton("Stage Patch", self, is_primary=True)
        btn_apply.setFixedHeight(30)
        btn_apply.clicked.connect(self.accept)
        btn_row.addWidget(btn_apply)

        lay.addLayout(btn_row)


class PatcherWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.patcher: Optional[BinaryPatcher] = None
        self._active_offset: int = 0

        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 4, 16, 14)
        outer.setSpacing(0)

        card = QFrame()
        card.setObjectName("PatcherCard")
        card.setStyleSheet("""
            #PatcherCard {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
        """)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 10, 14, 12)
        layout.setSpacing(10)

        # 1. Header & Action Buttons
        tb_layout = QHBoxLayout()
        tb_layout.setContentsMargins(0, 0, 0, 0)
        tb_layout.setSpacing(10)

        lbl_title = QLabel("STAGED BINARY PATCHES")
        lbl_title.setStyleSheet("font-size: 11px; font-weight: 700; color: #FFFFFF; letter-spacing: 0.7px; border: none; background: transparent;")
        tb_layout.addWidget(lbl_title)

        self.lbl_patch_count = QLabel("0 staged")
        self.lbl_patch_count.setStyleSheet("color: #9FA8A7; font-size: 11px; font-weight: 600; border: none; background: transparent;")
        tb_layout.addWidget(self.lbl_patch_count)

        tb_layout.addStretch()

        self.btn_nop = PillButton("NOP Fill", self, is_primary=False)
        self.btn_nop.setFixedHeight(28)
        self.btn_nop.clicked.connect(self._on_nop_clicked)
        tb_layout.addWidget(self.btn_nop)

        self.btn_invert = PillButton("Invert Jump", self, is_primary=False)
        self.btn_invert.setFixedHeight(28)
        self.btn_invert.clicked.connect(self._on_invert_clicked)
        tb_layout.addWidget(self.btn_invert)

        self.btn_custom = PillButton("Custom Patch", self, is_primary=False)
        self.btn_custom.setFixedHeight(28)
        self.btn_custom.clicked.connect(self._on_custom_clicked)
        tb_layout.addWidget(self.btn_custom)

        self.btn_export = PillButton("Export Patched Binary", self, is_primary=True)
        self.btn_export.setFixedHeight(28)
        self.btn_export.clicked.connect(self._on_export_clicked)
        tb_layout.addWidget(self.btn_export)

        layout.addLayout(tb_layout)

        # 2. Stacked Body: Table or Clean Empty Hint
        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels([
            "File Offset",
            "Original Bytes",
            "Patched Bytes",
            "Size (Bytes)",
            "Modification Description",
        ])
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)

        empty_box = QFrame()
        empty_box.setStyleSheet("background-color: #37353E; border: 1px dashed #565664; border-radius: 8px;")
        eb_lay = QVBoxLayout(empty_box)
        eb_lay.setAlignment(Qt.AlignCenter)
        lbl_empty = QLabel("No patches staged yet — click any byte above and use NOP Fill, Invert Jump, or Custom Patch.")
        lbl_empty.setStyleSheet("color: #9FA8A7; font-size: 12px; border: none; background: transparent;")
        eb_lay.addWidget(lbl_empty)

        self.body_stack = QStackedWidget()
        self.body_stack.addWidget(self.table)
        self.body_stack.addWidget(empty_box)
        self.body_stack.setCurrentWidget(empty_box)
        layout.addWidget(self.body_stack, 1)

        outer.addWidget(card)

    def set_active_offset(self, offset: int) -> None:
        self._active_offset = max(0, int(offset))

    def attach_file(self, file_path: str) -> None:
        self.patcher = BinaryPatcher(file_path)
        self._active_offset = 0
        self.refresh_table()

    def refresh_table(self) -> None:
        if not self.patcher:
            self.table.setRowCount(0)
            self.lbl_patch_count.setText("0 staged")
            self.body_stack.setCurrentIndex(1)
            return

        patches = self.patcher.get_patches()
        self.table.setRowCount(len(patches))
        self.lbl_patch_count.setText(f"{len(patches)} staged")
        self.lbl_patch_count.setStyleSheet(
            f"color: {'#D08770' if len(patches) > 0 else '#9FA8A7'}; font-size: 11px; font-weight: 600; border: none; background: transparent;"
        )
        self.body_stack.setCurrentIndex(0 if patches else 1)

        for row, p in enumerate(patches):
            item_offset = QTableWidgetItem(f"0x{p['offset']:08X}")
            item_offset.setFont(QFont("Consolas", 10))
            item_offset.setTextAlignment(Qt.AlignCenter)
            item_offset.setForeground(QColor("#9FA8A7"))
            self.table.setItem(row, 0, item_offset)

            item_orig = QTableWidgetItem(p["original_bytes"].hex(" ").upper())
            item_orig.setFont(QFont("Consolas", 10))
            item_orig.setTextAlignment(Qt.AlignCenter)
            item_orig.setForeground(QColor("#9FA8A7"))
            self.table.setItem(row, 1, item_orig)

            item_patch = QTableWidgetItem(p["new_bytes"].hex(" ").upper())
            item_patch.setFont(QFont("Consolas", 10, QFont.Bold))
            item_patch.setTextAlignment(Qt.AlignCenter)
            item_patch.setForeground(QColor("#D08770"))
            self.table.setItem(row, 2, item_patch)

            item_sz = QTableWidgetItem(str(p["size"]))
            item_sz.setFont(QFont("Consolas", 10))
            item_sz.setTextAlignment(Qt.AlignCenter)
            item_sz.setForeground(QColor("#D3DAD9"))
            self.table.setItem(row, 3, item_sz)

            item_desc = QTableWidgetItem(p["description"])
            item_desc.setFont(QFont("Segoe UI", 10))
            item_desc.setTextAlignment(Qt.AlignCenter)
            item_desc.setForeground(QColor("#D3DAD9"))
            self.table.setItem(row, 4, item_desc)

    @staticmethod
    def _parse_offset(text: str) -> int:
        t = text.strip()
        return int(t, 16) if t.lower().startswith("0x") else int(t, 16 if any(c in "abcdef" for c in t.lower()) else 10)

    def _on_nop_clicked(self) -> None:
        if not self.patcher:
            QMessageBox.warning(self, "No Binary", "Open a target binary first before staging patches.")
            return
        dlg = _ModernPatchDialog(
            "NOP Fill Patch",
            "Overwrite instructions with 0x90 (NOP) bytes starting at the target file offset.",
            self._active_offset,
            mode="nop",
            parent=self,
        )
        if dlg.exec() != QDialog.Accepted:
            return
        try:
            offset = self._parse_offset(dlg.txt_offset.text())
            count = dlg.spin_count.value() if dlg.spin_count else 1
            self.patcher.nop_out(offset, count)
            self.refresh_table()
        except Exception as e:
            QMessageBox.critical(self, "Patch Failed", f"Could not apply NOP patch: {e}")

    def _on_invert_clicked(self) -> None:
        if not self.patcher:
            QMessageBox.warning(self, "No Binary", "Open a target binary first before staging patches.")
            return
        dlg = _ModernPatchDialog(
            "Invert Conditional Jump",
            "Flip a conditional jump opcode (e.g., JE <-> JNE) at the target file offset.",
            self._active_offset,
            mode="invert",
            parent=self,
        )
        if dlg.exec() != QDialog.Accepted:
            return
        try:
            offset = self._parse_offset(dlg.txt_offset.text())
            self.patcher.invert_conditional_jump(offset)
            self.refresh_table()
        except Exception as e:
            QMessageBox.critical(self, "Inversion Failed", f"Could not invert jump: {e}")

    def _on_custom_clicked(self) -> None:
        if not self.patcher:
            QMessageBox.warning(self, "No Binary", "Open a target binary first before staging patches.")
            return
        dlg = _ModernPatchDialog(
            "Custom Hex Patch",
            "Write custom hex bytes at the specified file offset.",
            self._active_offset,
            mode="custom",
            parent=self,
        )
        if dlg.exec() != QDialog.Accepted:
            return
        try:
            offset = self._parse_offset(dlg.txt_offset.text())
            hex_str = dlg.txt_hex.text() if dlg.txt_hex else ""
            cleaned = hex_str.replace(" ", "").replace("0x", "")
            raw = bytes.fromhex(cleaned)
            self.patcher.patch_bytes(offset, raw, description="User Custom Hex Patch")
            self.refresh_table()
        except Exception as e:
            QMessageBox.critical(self, "Custom Patch Failed", f"Invalid hex patch: {e}")

    def _on_export_clicked(self) -> None:
        if not self.patcher or not self.patcher.patches:
            QMessageBox.information(self, "No Patches", "There are no staged patches to export.")
            return

        save_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Modified Executable Target",
            "patched_target.bin",
            "Executables (*.exe *.dll *.elf *.bin);;All Files (*.*)",
        )
        if not save_path:
            return

        try:
            out_file = self.patcher.export_patched_file(save_path)
            QMessageBox.information(self, "Export Succeeded", f"Patched executable exported successfully to:\n{out_file}")
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", f"Could not write patched file: {e}")
