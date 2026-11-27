"""
ReverseExe Pseudocode Decompiler Widget (Tab 9)
Presents reconstructed C pseudocode in an IDE-grade editor with line-number gutter,
semantic syntax highlighting, live search, KPI summary cards, unified 4-column layout,
EmptyStateWidget fallback, and clickable Symbol / Call Navigator.
"""

import re
from typing import List, Dict
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QPlainTextEdit,
    QTextEdit,
    QLabel,
    QPushButton,
    QFileDialog,
    QApplication,
    QMessageBox,
    QFrame,
    QSizePolicy,
    QStackedWidget,
    QGridLayout,
    QListWidget,
    QListWidgetItem,
)
from PySide6.QtGui import (
    QSyntaxHighlighter,
    QTextCharFormat,
    QColor,
    QFont,
    QPainter,
    QTextFormat,
    QTextCursor,
)
from PySide6.QtCore import Qt, QRect, QSize, QRegularExpression

from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.empty_state import EmptyStateWidget


_VA_RE = re.compile(r"Virtual Address:\s*(0x[0-9a-fA-F]+)")
_BLOCKS_RE = re.compile(r"Blocks:\s*(\d+)")
_CALL_RE = re.compile(r"\b(0x[0-9a-fA-F]+|sub_[0-9a-fA-F]+|[A-Za-z_][A-Za-z0-9_]*)\s*\(")
_LABEL_RE = re.compile(r"\b(loc_[0-9a-fA-F]+|Block_\d+)\b")


class CPseudocodeHighlighter(QSyntaxHighlighter):
    """Semantic C pseudocode highlighter tuned for the dark #37353E canvas."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.highlighting_rules = []

        # Control-flow keywords (Coral #D08770 bold)
        kw_fmt = QTextCharFormat()
        kw_fmt.setForeground(QColor("#D08770"))
        kw_fmt.setFontWeight(QFont.Bold)
        for kw in (
            r"\bif\b", r"\belse\b", r"\bwhile\b", r"\bfor\b", r"\breturn\b",
            r"\bgoto\b", r"\bswitch\b", r"\bcase\b", r"\bbreak\b", r"\b__asm\b",
        ):
            self.highlighting_rules.append((QRegularExpression(kw), kw_fmt))

        # C types & calling conventions (Soft Gold #EBCB8B)
        type_fmt = QTextCharFormat()
        type_fmt.setForeground(QColor("#EBCB8B"))
        for tp in (
            r"\bint64_t\b", r"\buint64_t\b", r"\bint32_t\b", r"\buint32_t\b",
            r"\buint16_t\b", r"\buint8_t\b", r"\bvoid\b", r"\bchar\b", r"\bbool\b",
            r"\b__fastcall\b", r"\b__stdcall\b", r"\b__cdecl\b",
        ):
            self.highlighting_rules.append((QRegularExpression(tp), type_fmt))

        # CPU registers & flags (Green #8FBC8F)
        reg_fmt = QTextCharFormat()
        reg_fmt.setForeground(QColor("#8FBC8F"))
        for reg in (
            r"\brax\b", r"\beax\b", r"\brbx\b", r"\bebx\b", r"\brcx\b", r"\becx\b",
            r"\brdx\b", r"\bedx\b", r"\brsi\b", r"\besi\b", r"\brdi\b", r"\bedi\b",
            r"\brsp\b", r"\besp\b", r"\brbp\b", r"\bebp\b",
            r"\br8\b", r"\br9\b", r"\br10\b", r"\br11\b", r"\br12\b", r"\br13\b",
            r"\br14\b", r"\br15\b", r"\bzf\b", r"\bcf\b", r"\brsp_frame\b",
        ):
            self.highlighting_rules.append((QRegularExpression(reg), reg_fmt))

        # Hex & numeric literals (#FFFFFF)
        num_fmt = QTextCharFormat()
        num_fmt.setForeground(QColor("#FFFFFF"))
        self.highlighting_rules.append((QRegularExpression(r"\b0x[0-9a-fA-F]+\b|\b[0-9]+\b"), num_fmt))

        # Comments (#85908F italic)
        comment_fmt = QTextCharFormat()
        comment_fmt.setForeground(QColor("#85908F"))
        comment_fmt.setFontItalic(True)
        self.highlighting_rules.append((QRegularExpression(r"//[^\n]*"), comment_fmt))

    def highlightBlock(self, text: str) -> None:
        for pattern, fmt in self.highlighting_rules:
            iterator = pattern.globalMatch(text)
            while iterator.hasNext():
                match = iterator.next()
                self.setFormat(match.capturedStart(), match.capturedLength(), fmt)


class _LineNumberArea(QWidget):
    def __init__(self, editor: "_CodeEditorWithGutter"):
        super().__init__(editor)
        self._editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self._editor.gutter_width(), 0)

    def paintEvent(self, event):
        self._editor.paint_gutter(event)


class _CodeEditorWithGutter(QPlainTextEdit):
    """Read-only C editor with line numbers and active-line highlight."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setReadOnly(True)
        self.setFont(QFont("Consolas", 10))
        self.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.setFrameShape(QFrame.NoFrame)
        self.setStyleSheet("""
            QPlainTextEdit {
                background-color: #37353E;
                color: #D3DAD9;
                border: none;
                padding: 8px 10px 8px 4px;
                font-family: Consolas, monospace;
                font-size: 12px;
                selection-background-color: #5A494C;
            }
        """)

        self._gutter = _LineNumberArea(self)
        self.blockCountChanged.connect(self._update_gutter_width)
        self.updateRequest.connect(self._update_gutter)
        self.cursorPositionChanged.connect(self._highlight_current_line)
        self._update_gutter_width(0)
        self._highlight_current_line()

    def gutter_width(self) -> int:
        digits = max(2, len(str(max(1, self.blockCount()))))
        return 18 + self.fontMetrics().horizontalAdvance("9") * digits

    def _update_gutter_width(self, _new_count: int) -> None:
        self.setViewportMargins(self.gutter_width(), 0, 0, 0)

    def _update_gutter(self, rect: QRect, dy: int) -> None:
        if dy:
            self._gutter.scroll(0, dy)
        else:
            self._gutter.update(0, rect.y(), self._gutter.width(), rect.height())
        if rect.contains(self.viewport().rect()):
            self._update_gutter_width(0)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        cr = self.contentsRect()
        self._gutter.setGeometry(QRect(cr.left(), cr.top(), self.gutter_width(), cr.height()))

    def _highlight_current_line(self) -> None:
        selections: List[QTextEdit.ExtraSelection] = []
        sel = QTextEdit.ExtraSelection()
        sel.format.setBackground(QColor(68, 68, 78, 130))
        sel.format.setProperty(QTextFormat.FullWidthSelection, True)
        sel.cursor = self.textCursor()
        sel.cursor.clearSelection()
        selections.append(sel)

        # VS Code / Ghidra style: highlight all occurrences of selected/cursor word
        word_cursor = self.textCursor()
        if not word_cursor.hasSelection():
            word_cursor.select(QTextCursor.WordUnderCursor)
        word = word_cursor.selectedText().strip()
        if len(word) >= 2 and re.match(r"^[A-Za-z0-9_]+$", word):
            doc = self.document()
            find_cur = doc.find(word)
            while not find_cur.isNull():
                wsel = QTextEdit.ExtraSelection()
                wsel.format.setBackground(QColor(113, 90, 90, 120))
                wsel.cursor = find_cur
                selections.append(wsel)
                find_cur = doc.find(word, find_cur)

        self.setExtraSelections(selections)

    def paint_gutter(self, event) -> None:
        painter = QPainter(self._gutter)
        painter.fillRect(event.rect(), QColor("#323039"))
        painter.setPen(QColor("#44444E"))
        painter.drawLine(self._gutter.width() - 1, event.rect().top(), self._gutter.width() - 1, event.rect().bottom())

        block = self.firstVisibleBlock()
        block_num = block.blockNumber()
        top = round(self.blockBoundingGeometry(block).translated(self.contentOffset()).top())
        bottom = top + round(self.blockBoundingRect(block).height())
        cur_block = self.textCursor().blockNumber()

        painter.setFont(QFont("Consolas", 9))
        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                painter.setPen(QColor("#D3DAD9") if block_num == cur_block else QColor("#787886"))
                painter.drawText(
                    0,
                    top,
                    self._gutter.width() - 8,
                    self.fontMetrics().height(),
                    Qt.AlignRight | Qt.AlignVCenter,
                    str(block_num + 1),
                )
            block = block.next()
            top = bottom
            bottom = top + round(self.blockBoundingRect(block).height())
            block_num += 1


class DecompilerViewWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._current_func: str = "None"
        self._current_code: str = ""
        self._clean_mode: bool = False
        self._font_size: int = 12

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("C Pseudocode")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        # Underline View Mode Switcher (Full Output | Clean Logic)
        seg_bar = QFrame()
        seg_bar.setObjectName("DecompModeBar")
        seg_bar.setStyleSheet("#DecompModeBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.mode_buttons: Dict[str, QPushButton] = {}
        for idx, m_label in enumerate(("Full Output", "Clean Logic")):
            btn = QPushButton(m_label)
            btn.setCheckable(True)
            btn.setChecked(m_label == "Full Output")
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
            btn.clicked.connect(lambda checked=False, m=m_label: self._set_view_mode(m))
            self.mode_buttons[m_label] = btn
            seg_lay.addWidget(btn)
            if idx == 0:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        self.txt_find = PillSearchInput("Find in pseudocode...", self)
        self.txt_find.setFixedWidth(205)
        self.txt_find.returnPressed.connect(self._find_next)
        top_bar.addWidget(self.txt_find)

        btn_find = PillButton("Find", self, is_primary=False)
        btn_find.setFixedHeight(28)
        btn_find.clicked.connect(self._find_next)
        top_bar.addWidget(btn_find)

        btn_font_up = PillButton("A+", self, is_primary=False)
        btn_font_up.setFixedHeight(28)
        btn_font_up.clicked.connect(lambda: self._adjust_font(1))
        top_bar.addWidget(btn_font_up)

        btn_font_dn = PillButton("A-", self, is_primary=False)
        btn_font_dn.setFixedHeight(28)
        btn_font_dn.clicked.connect(lambda: self._adjust_font(-1))
        top_bar.addWidget(btn_font_dn)

        self.btn_wrap = PillButton("Wrap", self, is_primary=False)
        self.btn_wrap.setCheckable(True)
        self.btn_wrap.setFixedHeight(28)
        self.btn_wrap.toggled.connect(self._toggle_wrap)
        top_bar.addWidget(self.btn_wrap)

        btn_export = PillButton("Export .c", self, is_primary=True)
        btn_export.setFixedHeight(28)
        btn_export.clicked.connect(self._export_file)
        top_bar.addWidget(btn_export)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_func = self._make_kpi("ACTIVE ROUTINE", "—", "No routine selected")
        self.kpi_loc = self._make_kpi("LINES OF CODE", "0", "Reconstructed C statements")
        self.kpi_flow = self._make_kpi("CONTROL FLOW", "0", "if / goto / loop branches")
        self.kpi_calls = self._make_kpi("CALLS & INLINE ASM", "0 / 0", "Calls / __asm blocks")
        for col, card in enumerate((self.kpi_func[0], self.kpi_loc[0], self.kpi_flow[0], self.kpi_calls[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Code Editor Card / Empty State (Columns 0..2)
        editor_wrap = QFrame()
        editor_wrap.setObjectName("DecompEditorWrap")
        editor_wrap.setStyleSheet("""
            #DecompEditorWrap {
                background-color: #37353E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
        """)
        ew_lay = QVBoxLayout(editor_wrap)
        ew_lay.setContentsMargins(2, 2, 2, 2)

        self.editor = _CodeEditorWithGutter(self)
        self.highlighter = CPseudocodeHighlighter(self.editor.document())
        ew_lay.addWidget(self.editor)

        self.empty_state = EmptyStateWidget(
            title="No Pseudocode Generated",
            subtitle="Open a binary or select a function to reconstruct its C pseudocode.",
            action_text="",
            parent=self,
        )

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(editor_wrap)
        self.left_stack.addWidget(self.empty_state)
        self.left_stack.setCurrentWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Routine Summary & Symbol Navigator (Column 3)
        self.inspector = QFrame()
        self.inspector.setObjectName("DecompInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #DecompInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #DecompInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("ROUTINE SUMMARY")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_name = QLabel("None")
        self.lbl_insp_name.setWordWrap(True)
        self.lbl_insp_name.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_name)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("va", "Virtual Addr"),
            ("blocks", "Basic Blocks"),
            ("branches", "Branches"),
            ("calls", "Calls"),
            ("asm", "Inline ASM"),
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

        lbl_refs = QLabel("CALLS & LABELS (CLICK TO JUMP)")
        lbl_refs.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 4px;")
        insp_lay.addWidget(lbl_refs)

        self.list_refs = QListWidget()
        self.list_refs.setStyleSheet("""
            QListWidget {
                background-color: #37353E;
                border: 1px solid #565664;
                border-radius: 6px;
                padding: 4px;
                color: #D3DAD9;
                font-family: Consolas;
                font-size: 11px;
                outline: 0;
            }
            QListWidget::item { padding: 4px 6px; border-radius: 4px; }
            QListWidget::item:selected { background-color: #5A494C; color: #FFFFFF; }
        """)
        self.list_refs.itemClicked.connect(self._jump_to_ref_item)
        insp_lay.addWidget(self.list_refs, 1)

        self.btn_copy_insp = PillButton("Copy C Code", self, is_primary=True)
        self.btn_copy_insp.setFixedHeight(32)
        self.btn_copy_insp.setEnabled(False)
        self.btn_copy_insp.clicked.connect(self._copy_code)
        insp_lay.addWidget(self.btn_copy_insp)

        self.btn_export_insp = PillButton("Export C File (.c)", self, is_primary=False)
        self.btn_export_insp.setFixedHeight(32)
        self.btn_export_insp.setEnabled(False)
        self.btn_export_insp.clicked.connect(self._export_file)
        insp_lay.addWidget(self.btn_export_insp)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("DecompKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #DecompKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #DecompKPI QLabel { border: none; background: transparent; }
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

    def set_pseudocode(self, code: str, func_name: str = "entry_point") -> None:
        self._current_code = code or ""
        self._current_func = func_name or "entry_point"
        self._render_pseudocode()

    def _set_view_mode(self, mode: str) -> None:
        self._clean_mode = (mode == "Clean Logic")
        for key, btn in self.mode_buttons.items():
            btn.setChecked(key == mode)
        self._render_pseudocode()

    def _adjust_font(self, delta: int) -> None:
        self._font_size = max(9, min(18, self._font_size + delta))
        self.editor.setStyleSheet(f"""
            QPlainTextEdit {{
                background-color: #37353E;
                color: #D3DAD9;
                border: none;
                padding: 8px 10px 8px 4px;
                font-family: Consolas, monospace;
                font-size: {self._font_size}px;
                selection-background-color: #5A494C;
            }}
        """)

    def _render_pseudocode(self) -> None:
        self.list_refs.clear()
        if not self._current_code.strip():
            self.editor.clear()
            self.left_stack.setCurrentWidget(self.empty_state)
            self.btn_copy_insp.setEnabled(False)
            self.btn_export_insp.setEnabled(False)
            return

        display_code = self._current_code
        if self._clean_mode:
            cleaned_lines = []
            for ln in self._current_code.splitlines():
                s = ln.strip()
                if s.startswith("__asm { nop") or s.startswith("__asm { endbr"):
                    continue
                cleaned_lines.append(ln)
            display_code = "\n".join(cleaned_lines)

        self.left_stack.setCurrentWidget(self.left_stack.widget(0))
        self.editor.setPlainText(display_code)
        self.btn_copy_insp.setEnabled(True)
        self.btn_export_insp.setEnabled(True)

        lines = display_code.splitlines()
        va_m = _VA_RE.search(self._current_code)
        blk_m = _BLOCKS_RE.search(self._current_code)
        va_str = va_m.group(1) if va_m else "—"
        blk_str = blk_m.group(1) if blk_m else "—"

        branch_cnt = sum(1 for ln in lines if re.search(r"\b(if|goto|while|for)\b", ln))
        asm_cnt = sum(1 for ln in lines if "__asm" in ln)

        call_cnt = 0
        for line_idx, ln in enumerate(lines):
            stripped = ln.strip()
            if stripped.startswith("//"):
                bm = _LABEL_RE.search(stripped)
                if bm:
                    item = QListWidgetItem(f"L{line_idx + 1:<4} {bm.group(1)}")
                    item.setData(Qt.UserRole, line_idx)
                    item.setForeground(QColor("#9FA8A7"))
                    self.list_refs.addItem(item)
                continue
            if line_idx > 4 and "(" in stripped and not stripped.startswith(("if ", "while ", "for ", "int64_t __")):
                cm = _CALL_RE.search(stripped)
                if cm:
                    call_cnt += 1
                    item = QListWidgetItem(f"L{line_idx + 1:<4} call {cm.group(1)}()")
                    item.setData(Qt.UserRole, line_idx)
                    item.setForeground(QColor("#D08770"))
                    self.list_refs.addItem(item)

        self.kpi_func[1].setText(self._current_func)
        self.kpi_func[2].setText(f"Virtual Address: {va_str}")
        self.kpi_loc[1].setText(f"{len(lines):,}")
        self.kpi_flow[1].setText(f"{branch_cnt:,}")
        self.kpi_calls[1].setText(f"{call_cnt} / {asm_cnt}")

        self.lbl_insp_name.setText(self._current_func)
        self.insp_fields["va"].setText(va_str)
        self.insp_fields["blocks"].setText(blk_str)
        self.insp_fields["branches"].setText(str(branch_cnt))
        self.insp_fields["calls"].setText(str(call_cnt))
        self.insp_fields["asm"].setText(str(asm_cnt))

    def _jump_to_ref_item(self, item: QListWidgetItem) -> None:
        line_idx = item.data(Qt.UserRole)
        if isinstance(line_idx, int):
            doc = self.editor.document()
            block = doc.findBlockByNumber(line_idx)
            if block.isValid():
                cursor = self.editor.textCursor()
                cursor.setPosition(block.position())
                self.editor.setTextCursor(cursor)
                self.editor.centerCursor()

    def _find_next(self) -> None:
        query = self.txt_find.text().strip()
        if not query:
            return
        if not self.editor.find(query):
            cursor = self.editor.textCursor()
            cursor.setPosition(0)
            self.editor.setTextCursor(cursor)
            self.editor.find(query)

    def _toggle_wrap(self, checked: bool) -> None:
        self.editor.setLineWrapMode(QPlainTextEdit.WidgetWidth if checked else QPlainTextEdit.NoWrap)

    def _copy_code(self) -> None:
        text = self.editor.toPlainText()
        if text:
            QApplication.clipboard().setText(text)
            QMessageBox.information(self, "Copied", "Decompiled C code copied to clipboard.")

    def _export_file(self) -> None:
        text = self.editor.toPlainText()
        if not text:
            return
        default_name = f"{self._current_func}.c" if self._current_func != "None" else "decompiled_func.c"
        path, _ = QFileDialog.getSaveFileName(self, "Save Decompiled C File", default_name, "C Source Files (*.c)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            QMessageBox.information(self, "Exported", f"Successfully saved to:\n{path}")
