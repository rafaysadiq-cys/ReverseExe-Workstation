"""
ReverseExe Interactive Disassembly Widget (Tab 6)
Renders decoded machine instructions with semantic syntax coloring,
underline filters, KPI summary strip, unified 4-column alignment,
EmptyStateWidget fallback, Selected Instruction Inspector, and ASM export.
"""

import re
from typing import List, Dict, Any, Optional
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QLabel,
    QFrame,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QGridLayout,
    QFileDialog,
    QMessageBox,
    QApplication,
)
from PySide6.QtGui import QColor, QFont
from PySide6.QtCore import Qt

from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.empty_state import EmptyStateWidget


_HEX_TARGET_RE = re.compile(r"0x([0-9a-fA-F]+)")


class DisassemblyViewWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.raw_instructions: List[Dict[str, Any]] = []
        self._active_mode: str = "All"
        self._selected_insn: Dict[str, Any] = {}
        self._addr_to_raw_idx: Dict[int, int] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar (Title + Clean Underline Filters + Search + Jump + Export)
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Disassembly Listing")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        seg_bar = QFrame()
        seg_bar.setObjectName("DisasmFilterBar")
        seg_bar.setStyleSheet("#DisasmFilterBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.filter_buttons: Dict[str, QPushButton] = {}
        modes = ["All", "Calls", "Jumps", "Returns && Syscalls"]
        for idx, label in enumerate(modes):
            mode_key = label.replace("&&", "&")
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setChecked(mode_key == "All")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(28)
            btn.setStyleSheet("""
                QPushButton {
                    background: transparent;
                    color: #9FA8A7;
                    border: none;
                    border-bottom: 2px solid transparent;
                    border-radius: 0px;
                    padding: 4px 12px;
                    font-size: 12px;
                    font-weight: 600;
                }
                QPushButton:checked {
                    color: #FFFFFF;
                    background: transparent;
                    border-bottom: 2px solid #D3DAD9;
                }
                QPushButton:hover:!checked {
                    color: #D3DAD9;
                    background: transparent;
                    border-bottom: 2px solid #565664;
                }
            """)
            btn.clicked.connect(lambda checked=False, m=mode_key: self._set_filter_mode(m))
            self.filter_buttons[mode_key] = btn
            seg_lay.addWidget(btn)

            if idx < len(modes) - 1:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        self.txt_filter = PillSearchInput("Filter opcode or address...", self)
        self.txt_filter.setFixedWidth(220)
        self.txt_filter.textChanged.connect(lambda _: self._apply_filter())
        top_bar.addWidget(self.txt_filter)

        self.txt_jump = PillSearchInput("Jump 0x...", self)
        self.txt_jump.setFixedWidth(145)
        self.txt_jump.returnPressed.connect(self._on_jump_clicked)
        top_bar.addWidget(self.txt_jump)

        btn_jump = PillButton("Jump", self, is_primary=False)
        btn_jump.setFixedHeight(28)
        btn_jump.clicked.connect(self._on_jump_clicked)
        top_bar.addWidget(btn_jump)

        btn_export = PillButton("Export ASM", self, is_primary=False)
        btn_export.setFixedHeight(28)
        btn_export.clicked.connect(self._export_asm)
        top_bar.addWidget(btn_export)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid: 4 KPI Cards (Row 0) + Table [3 cols] & Inspector [1 col] (Row 1)
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_total = self._make_kpi("INSTRUCTIONS", "0", "Decoded in active routine")
        self.kpi_calls = self._make_kpi("CALLS", "0", "Subroutine & API calls")
        self.kpi_jumps = self._make_kpi("BRANCHES / JUMPS", "0", "Conditional & direct")
        self.kpi_rets = self._make_kpi("RETURNS / SYSCALLS", "0", "Exit & kernel traps")
        for col, card in enumerate((self.kpi_total[0], self.kpi_calls[0], self.kpi_jumps[0], self.kpi_rets[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Content Stack (Spans Columns 0..2)
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels([
            "Address",
            "Opcode Bytes",
            "Mnemonic",
            "Operands / Target",
        ])
        self.table.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table.setColumnWidth(0, 125)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table.setColumnWidth(1, 210)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Interactive)
        self.table.setColumnWidth(2, 115)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setShowGrid(False)
        self.table.setFont(QFont("Consolas", 10))
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.itemDoubleClicked.connect(self._on_row_double_clicked)

        self.empty_state = EmptyStateWidget(
            title="No Instructions Found",
            subtitle="No decoded instructions matched your current filter or search query.",
            action_text="Show All Instructions",
            parent=self,
        )
        self.empty_state.action_clicked.connect(self._reset_filters)

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(self.table)
        self.left_stack.addWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Selected Instruction Inspector (Column 3 — aligned under 4th KPI card)
        self.inspector = QFrame()
        self.inspector.setObjectName("DisasmInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #DisasmInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #DisasmInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SELECTED INSTRUCTION")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_insn = QLabel("Select an instruction")
        self.lbl_insp_insn.setWordWrap(True)
        self.lbl_insp_insn.setStyleSheet("color: #FFFFFF; font-size: 14px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_insn)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("address", "Address"),
            ("bytes", "Opcode Bytes"),
            ("size", "Length"),
            ("category", "Operation"),
            ("target", "Branch Target"),
        ]):
            lk = QLabel(title)
            lk.setFixedWidth(82)
            lk.setStyleSheet("color: #9FA8A7; font-size: 11px;")
            lv = QLabel("—")
            lv.setWordWrap(True)
            lv.setStyleSheet("color: #D3DAD9; font-size: 11px; font-family: Consolas;")
            self.insp_grid.addWidget(lk, r, 0, Qt.AlignTop)
            self.insp_grid.addWidget(lv, r, 1)
            self.insp_fields[key] = lv
        self.insp_grid.setColumnStretch(1, 1)
        insp_lay.addLayout(self.insp_grid)

        insp_lay.addStretch()

        self.btn_follow = PillButton("Follow Target", self, is_primary=True)
        self.btn_follow.setFixedHeight(32)
        self.btn_follow.setEnabled(False)
        self.btn_follow.clicked.connect(self._follow_selected_target)
        insp_lay.addWidget(self.btn_follow)

        self.btn_copy_insn = PillButton("Copy Instruction", self, is_primary=False)
        self.btn_copy_insn.setFixedHeight(32)
        self.btn_copy_insn.setEnabled(False)
        self.btn_copy_insn.clicked.connect(self._copy_selected_instruction)
        insp_lay.addWidget(self.btn_copy_insn)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("DisasmKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #DisasmKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #DisasmKPI QLabel { border: none; background: transparent; }
        """)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(3)
        lt = QLabel(title)
        lt.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.7px;")
        lv = QLabel(val)
        lv.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700;")
        ls = QLabel(sub)
        ls.setStyleSheet("color: #D3DAD9; font-size: 11px;")
        lay.addWidget(lt)
        lay.addWidget(lv)
        lay.addWidget(ls)
        return card, lv, ls

    def _set_filter_mode(self, mode: str) -> None:
        self._active_mode = mode
        for key, btn in self.filter_buttons.items():
            btn.setChecked(key == mode)
        self._apply_filter()

    def _reset_filters(self) -> None:
        self.txt_filter.clear()
        self._set_filter_mode("All")

    def populate_instructions(self, instructions: List[Dict[str, Any]]) -> None:
        self.raw_instructions = instructions or []
        self._addr_to_raw_idx = {
            i.get("address"): idx for idx, i in enumerate(self.raw_instructions) if "address" in i
        }
        self.txt_filter.clear()
        self._set_filter_mode("All")

        total = len(self.raw_instructions)
        calls = sum(1 for i in self.raw_instructions if i.get("is_call") or i.get("mnemonic", "").lower() == "call")
        jumps = sum(
            1 for i in self.raw_instructions
            if (i.get("is_branch") or i.get("mnemonic", "").lower().startswith("j")) and not i.get("is_call")
        )
        rets = sum(
            1 for i in self.raw_instructions
            if i.get("is_ret") or i.get("mnemonic", "").lower() in ("ret", "retn", "syscall", "int", "hlt")
        )

        self.kpi_total[1].setText(f"{total:,}")
        self.kpi_calls[1].setText(f"{calls:,}")
        self.kpi_jumps[1].setText(f"{jumps:,}")
        self.kpi_rets[1].setText(f"{rets:,}")

        self._apply_filter()

    def _apply_filter(self) -> None:
        q = self.txt_filter.text().strip().lower()
        mode = self._active_mode

        filtered: List[Dict[str, Any]] = []
        for i in self.raw_instructions:
            mnem = i.get("mnemonic", "").lower()
            is_call = bool(i.get("is_call") or mnem == "call")
            is_jump = bool((i.get("is_branch") or mnem.startswith("j")) and not is_call)
            is_ret_sys = bool(i.get("is_ret") or mnem in ("ret", "retn", "syscall", "int", "hlt"))

            if mode == "Calls" and not is_call:
                continue
            elif mode == "Jumps" and not is_jump:
                continue
            elif mode == "Returns & Syscalls" and not is_ret_sys:
                continue

            if q:
                addr_hex = i.get("address_hex", f"0x{i.get('address', 0):08X}").lower()
                if q not in mnem and q not in i.get("op_str", "").lower() and q not in addr_hex:
                    continue
            filtered.append(i)

        if not filtered:
            self.table.setRowCount(0)
            self._clear_inspector()
            if not self.raw_instructions:
                self.empty_state.set_message(
                    "No Disassembly Available",
                    "Open a target binary or select a function to inspect its machine instructions.",
                    "",
                )
            else:
                self.empty_state.set_message(
                    "No Matching Instructions",
                    f"No instructions matched '{self._active_mode}' or your current search text.",
                    "Show All Instructions",
                )
            self.left_stack.setCurrentWidget(self.empty_state)
            return

        self.left_stack.setCurrentWidget(self.table)
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(filtered))

        for row, insn in enumerate(filtered):
            mnem = insn.get("mnemonic", "")
            ml = mnem.lower()
            is_call = bool(insn.get("is_call") or ml == "call")
            is_jump = bool((insn.get("is_branch") or ml.startswith("j")) and not is_call)
            is_ret_sys = bool(insn.get("is_ret") or ml in ("ret", "retn", "syscall", "int"))

            addr_str = insn.get("address_hex", f"0x{insn.get('address', 0):08X}")
            item_addr = QTableWidgetItem(addr_str)
            item_addr.setForeground(QColor("#9FA8A7"))
            item_addr.setTextAlignment(Qt.AlignCenter)
            item_addr.setData(Qt.UserRole, insn)
            self.table.setItem(row, 0, item_addr)

            item_bytes = QTableWidgetItem(insn.get("bytes", ""))
            item_bytes.setForeground(QColor("#9FA8A7"))
            item_bytes.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, 1, item_bytes)

            item_m = QTableWidgetItem(mnem)
            item_m.setTextAlignment(Qt.AlignCenter)
            if is_call:
                item_m.setForeground(QColor("#D08770"))
                item_m.setFont(QFont("Consolas", 10, QFont.Bold))
            elif is_jump:
                item_m.setForeground(QColor("#EBCB8B"))
                item_m.setFont(QFont("Consolas", 10, QFont.Bold))
            elif is_ret_sys:
                item_m.setForeground(QColor("#8FBC8F"))
                item_m.setFont(QFont("Consolas", 10, QFont.Bold))
            elif ml in ("nop", "int3"):
                item_m.setForeground(QColor("#787886"))
            else:
                item_m.setForeground(QColor("#FFFFFF"))
            self.table.setItem(row, 2, item_m)

            item_ops = QTableWidgetItem(insn.get("op_str", ""))
            item_ops.setTextAlignment(Qt.AlignCenter)
            item_ops.setForeground(QColor("#D3DAD9"))
            self.table.setItem(row, 3, item_ops)

        self.table.setUpdatesEnabled(True)
        self.table.selectRow(0)

    def _clear_inspector(self) -> None:
        self._selected_insn = {}
        self.lbl_insp_insn.setText("Select an instruction")
        for lv in self.insp_fields.values():
            lv.setText("—")
        self.btn_follow.setEnabled(False)
        self.btn_copy_insn.setEnabled(False)

    def _parse_branch_target(self, insn: Dict[str, Any]) -> Optional[int]:
        ml = insn.get("mnemonic", "").lower()
        if not (insn.get("is_call") or insn.get("is_branch") or ml == "call" or ml.startswith("j")):
            return None
        m = _HEX_TARGET_RE.search(insn.get("op_str", ""))
        if not m:
            return None
        try:
            return int(m.group(1), 16)
        except ValueError:
            return None

    def _on_selection_changed(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self._clear_inspector()
            return
        item = self.table.item(rows[0].row(), 0)
        insn = item.data(Qt.UserRole) if item else None
        if not isinstance(insn, dict):
            self._clear_inspector()
            return

        self._selected_insn = insn
        mnem = insn.get("mnemonic", "")
        ops = insn.get("op_str", "")
        ml = mnem.lower()
        raw_bytes = insn.get("bytes", "")
        byte_len = len(raw_bytes.split()) if raw_bytes else 0

        if insn.get("is_call") or ml == "call":
            cat = "Subroutine Call"
        elif insn.get("is_branch") or ml.startswith("j"):
            cat = "Control Flow Jump"
        elif insn.get("is_ret") or ml in ("ret", "retn"):
            cat = "Function Return"
        elif ml in ("syscall", "int"):
            cat = "Kernel Syscall"
        elif ml in ("nop", "int3"):
            cat = "Alignment Padding"
        else:
            cat = "Data / ALU"

        target_addr = self._parse_branch_target(insn)
        target_str = f"0x{target_addr:08X}" if target_addr is not None else "—"
        can_follow = target_addr is not None and target_addr in self._addr_to_raw_idx

        self.lbl_insp_insn.setText(f"{mnem} {ops}".strip())
        self.insp_fields["address"].setText(insn.get("address_hex", f"0x{insn.get('address', 0):08X}"))
        self.insp_fields["bytes"].setText(raw_bytes or "—")
        self.insp_fields["size"].setText(f"{byte_len} bytes" if byte_len else "—")
        self.insp_fields["category"].setText(cat)
        self.insp_fields["target"].setText(target_str)
        self.btn_follow.setEnabled(can_follow)
        self.btn_copy_insn.setEnabled(True)

    def _on_row_double_clicked(self, item: QTableWidgetItem) -> None:
        row_item = self.table.item(item.row(), 0)
        insn = row_item.data(Qt.UserRole) if row_item else None
        if not isinstance(insn, dict):
            return
        target_addr = self._parse_branch_target(insn)
        if target_addr is not None and target_addr in self._addr_to_raw_idx:
            self._jump_to_int(target_addr)

    def _follow_selected_target(self) -> None:
        if not self._selected_insn:
            return
        target_addr = self._parse_branch_target(self._selected_insn)
        if target_addr is not None:
            self._jump_to_int(target_addr)

    def _jump_to_int(self, target_addr: int) -> None:
        if self.txt_filter.text().strip() or self._active_mode != "All":
            self._reset_filters()
        row = self._addr_to_raw_idx.get(target_addr)
        if row is not None and row < self.table.rowCount():
            self.table.selectRow(row)
            self.table.scrollToItem(self.table.item(row, 0))
            return
        QMessageBox.information(self, "Address Not Found", f"Address 0x{target_addr:X} is not in the active routine.")

    def _on_jump_clicked(self) -> None:
        target_str = self.txt_jump.text().strip()
        if not target_str:
            return
        try:
            target_addr = int(target_str, 16) if target_str.startswith("0x") or any(c in "abcdefABCDEF" for c in target_str) else int(target_str)
        except ValueError:
            QMessageBox.warning(self, "Invalid Address", f"Could not parse address: {target_str}")
            return
        self._jump_to_int(target_addr)

    def _copy_selected_instruction(self) -> None:
        if not self._selected_insn:
            return
        addr = self._selected_insn.get("address_hex", f"0x{self._selected_insn.get('address', 0):08X}")
        mnem = self._selected_insn.get("mnemonic", "")
        ops = self._selected_insn.get("op_str", "")
        QApplication.clipboard().setText(f"{addr}: {mnem} {ops}".strip())

    def _export_asm(self) -> None:
        if not self.raw_instructions:
            QMessageBox.information(self, "No Disassembly", "Open a target binary first before exporting disassembly.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Disassembly", "disassembly.asm", "Assembly Files (*.asm *.txt)")
        if not path:
            return
        lines = []
        for insn in self.raw_instructions:
            addr = insn.get("address_hex", f"0x{insn.get('address', 0):08X}")
            b = insn.get("bytes", "")
            mnem = insn.get("mnemonic", "")
            ops = insn.get("op_str", "")
            lines.append(f"{addr}  {b:<24}  {mnem:<8} {ops}")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        QMessageBox.information(self, "Export Complete", f"Disassembly exported to:\n{path}")
