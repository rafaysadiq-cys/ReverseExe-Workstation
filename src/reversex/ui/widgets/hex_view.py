"""
ReverseExe Virtualized Hex & Byte Viewer Widget (Tab 10)
Provides high-performance memory-mapped hex/ASCII inspection with column ruler,
click-to-select byte highlighting, live Hex/ASCII search, KPI summary cards,
unified 4-column layout, and a live Multi-Type Byte Inspector.
"""

import os
import mmap
import struct
from typing import Optional, Dict
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QAbstractScrollArea,
    QLabel,
    QPushButton,
    QMessageBox,
    QFrame,
    QSizePolicy,
    QStackedWidget,
    QGridLayout,
    QApplication,
)
from PySide6.QtGui import (
    QPainter,
    QFont,
    QColor,
    QPen,
    QBrush,
)
from PySide6.QtCore import Qt, QRect, Signal

from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.empty_state import EmptyStateWidget


BYTES_PER_ROW = 16
ROW_HEIGHT = 21
HEADER_HEIGHT = 26
FONT_FAMILY = "Consolas"
FONT_SIZE = 10


class HexCanvas(QAbstractScrollArea):
    byte_selected = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.file_path: Optional[str] = None
        self.file_size = 0
        self.mmap_obj: Optional[mmap.mmap] = None
        self.file_handle = None

        self.selected_offset: Optional[int] = None
        self.font = QFont(FONT_FAMILY, FONT_SIZE)
        self.font.setStyleHint(QFont.Monospace)
        self.bold_font = QFont(FONT_FAMILY, FONT_SIZE, QFont.Bold)

        self.viewport().setFont(self.font)
        self.setFrameShape(QFrame.NoFrame)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOn)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.setCursor(Qt.IBeamCursor)

        # Layout geometry constants
        self._offset_x = 14
        self._hex_start_x = 114
        self._byte_step = 26
        self._mid_gap = 12

    def _byte_x(self, byte_idx: int) -> int:
        return self._hex_start_x + (byte_idx * self._byte_step) + (self._mid_gap if byte_idx >= 8 else 0)

    def _ascii_start_x(self) -> int:
        return self._hex_start_x + (BYTES_PER_ROW * self._byte_step) + self._mid_gap + 22

    def load_file(self, file_path: str) -> None:
        """Loads target file using memory-mapping for sub-millisecond viewport rendering."""
        self.close_file()
        if not os.path.exists(file_path):
            return

        self.file_path = file_path
        self.file_size = os.path.getsize(file_path)

        if self.file_size > 0:
            self.file_handle = open(file_path, "rb")
            self.mmap_obj = mmap.mmap(self.file_handle.fileno(), 0, access=mmap.ACCESS_READ)
            self.selected_offset = 0
        else:
            self.mmap_obj = None
            self.selected_offset = None

        self._update_scroll_range()
        self.viewport().update()
        if self.selected_offset is not None:
            self.byte_selected.emit(self.selected_offset)

    def close_file(self) -> None:
        if self.mmap_obj:
            self.mmap_obj.close()
            self.mmap_obj = None
        if self.file_handle:
            self.file_handle.close()
            self.file_handle = None
        self.file_size = 0
        self.file_path = None
        self.selected_offset = None

    def read_bytes_at(self, offset: int, count: int) -> bytes:
        if not self.mmap_obj or offset < 0 or offset >= self.file_size:
            return b""
        end = min(self.file_size, offset + count)
        return self.mmap_obj[offset:end]

    def _update_scroll_range(self) -> None:
        total_rows = (self.file_size + BYTES_PER_ROW - 1) // BYTES_PER_ROW
        visible_rows = max(1, (self.viewport().height() - HEADER_HEIGHT) // ROW_HEIGHT)
        max_scroll = max(0, total_rows - visible_rows)
        self.verticalScrollBar().setRange(0, max_scroll)
        self.verticalScrollBar().setPageStep(visible_rows)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._update_scroll_range()

    def mousePressEvent(self, event) -> None:
        super().mousePressEvent(event)
        if not self.mmap_obj or self.file_size == 0:
            return
        pos = event.position().toPoint() if hasattr(event, "position") else event.pos()
        if pos.y() < HEADER_HEIGHT:
            return

        row_in_view = (pos.y() - HEADER_HEIGHT) // ROW_HEIGHT
        row_idx = self.verticalScrollBar().value() + row_in_view
        row_offset = row_idx * BYTES_PER_ROW
        if row_offset >= self.file_size:
            return

        clicked_byte: Optional[int] = None
        ascii_x = self._ascii_start_x()
        if pos.x() >= ascii_x:
            char_w = self.fontMetrics().horizontalAdvance("W")
            idx = (pos.x() - ascii_x) // max(1, char_w)
            if 0 <= idx < BYTES_PER_ROW:
                clicked_byte = int(idx)
        elif pos.x() >= self._hex_start_x:
            for b_idx in range(BYTES_PER_ROW):
                bx = self._byte_x(b_idx)
                if bx - 3 <= pos.x() <= bx + self._byte_step - 3:
                    clicked_byte = b_idx
                    break

        if clicked_byte is not None:
            target = row_offset + clicked_byte
            if 0 <= target < self.file_size:
                self.selected_offset = target
                self.setFocus()
                self.viewport().update()
                self.byte_selected.emit(target)

    def keyPressEvent(self, event) -> None:
        if not self.mmap_obj or self.file_size == 0:
            super().keyPressEvent(event)
            return

        cur = self.selected_offset if self.selected_offset is not None else 0
        key = event.key()
        mods = event.modifiers()
        visible_rows = max(1, (self.viewport().height() - HEADER_HEIGHT) // ROW_HEIGHT)

        if key == Qt.Key_Left:
            nxt = max(0, cur - 1)
        elif key == Qt.Key_Right:
            nxt = min(self.file_size - 1, cur + 1)
        elif key == Qt.Key_Up:
            nxt = max(0, cur - BYTES_PER_ROW)
        elif key == Qt.Key_Down:
            nxt = min(self.file_size - 1, cur + BYTES_PER_ROW)
        elif key == Qt.Key_PageUp:
            nxt = max(0, cur - visible_rows * BYTES_PER_ROW)
        elif key == Qt.Key_PageDown:
            nxt = min(self.file_size - 1, cur + visible_rows * BYTES_PER_ROW)
        elif key == Qt.Key_Home:
            nxt = 0 if (mods & Qt.ControlModifier) else (cur // BYTES_PER_ROW) * BYTES_PER_ROW
        elif key == Qt.Key_End:
            nxt = self.file_size - 1 if (mods & Qt.ControlModifier) else min(self.file_size - 1, ((cur // BYTES_PER_ROW) + 1) * BYTES_PER_ROW - 1)
        else:
            super().keyPressEvent(event)
            return

        self.selected_offset = nxt
        target_row = nxt // BYTES_PER_ROW
        top_row = self.verticalScrollBar().value()
        if target_row < top_row:
            self.verticalScrollBar().setValue(target_row)
        elif target_row >= top_row + visible_rows:
            self.verticalScrollBar().setValue(target_row - visible_rows + 1)

        self.viewport().update()
        self.byte_selected.emit(nxt)

    def paintEvent(self, event) -> None:
        painter = QPainter(self.viewport())
        painter.fillRect(self.viewport().rect(), QColor("#37353E"))
        painter.setFont(self.font)

        if not self.mmap_obj or self.file_size == 0:
            painter.setPen(QColor("#9FA8A7"))
            painter.drawText(self.viewport().rect(), Qt.AlignCenter, "Open a binary to inspect raw bytes")
            return

        ascii_start_x = self._ascii_start_x()
        char_w = self.fontMetrics().horizontalAdvance("W")

        # 1. Sticky Column Ruler Header
        painter.fillRect(QRect(0, 0, self.viewport().width(), HEADER_HEIGHT), QColor("#323039"))
        painter.setPen(QPen(QColor("#44444E"), 1))
        painter.drawLine(0, HEADER_HEIGHT - 1, self.viewport().width(), HEADER_HEIGHT - 1)
        painter.setFont(self.bold_font)
        painter.setPen(QColor("#9FA8A7"))
        painter.drawText(self._offset_x, 18, "OFFSET")
        for b_idx in range(BYTES_PER_ROW):
            painter.drawText(self._byte_x(b_idx), 18, f"{b_idx:02X}")
        painter.drawText(ascii_start_x, 18, "ASCII")

        # Vertical dividers
        painter.setPen(QPen(QColor("#44444E"), 1))
        painter.drawLine(self._hex_start_x - 12, 0, self._hex_start_x - 12, self.viewport().height())
        painter.drawLine(ascii_start_x - 12, 0, ascii_start_x - 12, self.viewport().height())

        painter.setFont(self.font)
        start_row = self.verticalScrollBar().value()
        visible_rows = ((self.viewport().height() - HEADER_HEIGHT) // ROW_HEIGHT) + 2
        total_rows = (self.file_size + BYTES_PER_ROW - 1) // BYTES_PER_ROW

        color_offset = QColor("#9FA8A7")
        color_hex = QColor("#D3DAD9")
        color_ascii = QColor("#D3DAD9")
        color_null = QColor("#565664")

        for i in range(visible_rows):
            row_idx = start_row + i
            if row_idx >= total_rows:
                break

            row_offset = row_idx * BYTES_PER_ROW
            row_top = HEADER_HEIGHT + i * ROW_HEIGHT
            y_pos = row_top + ROW_HEIGHT - 5

            # Subtle alternating row tint
            if row_idx % 2 == 1:
                painter.fillRect(QRect(0, row_top, self.viewport().width(), ROW_HEIGHT), QColor(68, 68, 78, 45))

            painter.setPen(color_offset)
            painter.drawText(self._offset_x, y_pos, f"{row_offset:08X}")

            row_length = min(BYTES_PER_ROW, self.file_size - row_offset)
            try:
                row_bytes = self.mmap_obj[row_offset:row_offset + row_length]
            except Exception:
                break

            for byte_idx in range(row_length):
                b = row_bytes[byte_idx]
                abs_off = row_offset + byte_idx
                is_sel = (self.selected_offset == abs_off)
                bx = self._byte_x(byte_idx)
                ax = ascii_start_x + byte_idx * char_w

                if is_sel:
                    painter.fillRect(QRect(bx - 3, row_top + 2, self._byte_step - 2, ROW_HEIGHT - 3), QColor("#715A5A"))
                    painter.fillRect(QRect(ax - 1, row_top + 2, char_w + 1, ROW_HEIGHT - 3), QColor("#715A5A"))
                    painter.setPen(QColor("#FFFFFF"))
                else:
                    painter.setPen(color_null if b == 0 else color_hex)

                painter.drawText(bx, y_pos, f"{b:02X}")

                ch = chr(b) if 32 <= b <= 126 else "."
                if is_sel:
                    painter.setPen(QColor("#FFFFFF"))
                elif 32 <= b <= 126:
                    painter.setPen(color_ascii)
                else:
                    painter.setPen(color_null)
                painter.drawText(ax, y_pos, ch)

    def jump_to_offset(self, offset: int) -> None:
        """Navigates viewport directly to requested offset and selects the byte."""
        if offset < 0 or offset >= self.file_size:
            return
        self.selected_offset = offset
        target_row = offset // BYTES_PER_ROW
        self.verticalScrollBar().setValue(target_row)
        self.viewport().update()
        self.byte_selected.emit(offset)


class HexViewerWidget(QWidget):
    byte_selected = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._last_search_pos: int = -1

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 8)
        layout.setSpacing(12)

        # 1. Top Header Bar
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Hex Viewer & Patcher")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        self.txt_find = PillSearchInput("Find hex (e.g. 7F 45) or ASCII...", self)
        self.txt_find.setFixedWidth(220)
        self.txt_find.returnPressed.connect(self._on_find_next)
        top_bar.addWidget(self.txt_find)

        btn_find = PillButton("Find Next", self, is_primary=False)
        btn_find.setFixedHeight(28)
        btn_find.clicked.connect(self._on_find_next)
        top_bar.addWidget(btn_find)

        self.txt_goto = PillSearchInput("Jump 0x...", self)
        self.txt_goto.setFixedWidth(145)
        self.txt_goto.returnPressed.connect(self._on_jump_clicked)
        top_bar.addWidget(self.txt_goto)

        btn_jump = PillButton("Jump", self, is_primary=False)
        btn_jump.setFixedHeight(28)
        btn_jump.clicked.connect(self._on_jump_clicked)
        top_bar.addWidget(btn_jump)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_size = self._make_kpi("MAPPED SIZE", "0 B", "0 bytes mapped")
        self.kpi_off = self._make_kpi("SELECTED OFFSET", "0x00000000", "Click any byte to inspect")
        self.kpi_val = self._make_kpi("BYTE VALUE", "—", "Hex / Decimal")
        self.kpi_magic = self._make_kpi("FILE HEADER", "—", "First 4 bytes")
        for col, card in enumerate((self.kpi_size[0], self.kpi_off[0], self.kpi_val[0], self.kpi_magic[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Hex Canvas Card / Empty State (Columns 0..2)
        canvas_wrap = QFrame()
        canvas_wrap.setObjectName("HexCanvasWrap")
        canvas_wrap.setStyleSheet("""
            #HexCanvasWrap {
                background-color: #37353E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
        """)
        cw_lay = QVBoxLayout(canvas_wrap)
        cw_lay.setContentsMargins(2, 2, 2, 2)

        self.canvas = HexCanvas(self)
        self.canvas.byte_selected.connect(self._on_byte_selected)
        cw_lay.addWidget(self.canvas)

        self.empty_state = EmptyStateWidget(
            title="No Binary Mapped",
            subtitle="Open an executable or raw binary to inspect and patch bytes.",
            action_text="",
            parent=self,
        )

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(canvas_wrap)
        self.left_stack.addWidget(self.empty_state)
        self.left_stack.setCurrentWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Byte Data Inspector (Column 3)
        self.inspector = QFrame()
        self.inspector.setObjectName("HexInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #HexInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #HexInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("BYTE INSPECTOR")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_off = QLabel("0x00000000")
        self.lbl_insp_off.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_off)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("hex_bin", "Hex / Binary"),
            ("ascii", "ASCII Char"),
            ("u8", "UInt8 / Int8"),
            ("u16", "UInt16 (LE)"),
            ("u32", "UInt32 (LE)"),
            ("u64", "UInt64 (LE)"),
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

        self.btn_copy_off = PillButton("Copy Offset", self, is_primary=True)
        self.btn_copy_off.setFixedHeight(32)
        self.btn_copy_off.setEnabled(False)
        self.btn_copy_off.clicked.connect(self._copy_offset)
        insp_lay.addWidget(self.btn_copy_off)

        self.btn_copy_row = PillButton("Copy 16 Bytes", self, is_primary=False)
        self.btn_copy_row.setFixedHeight(32)
        self.btn_copy_row.setEnabled(False)
        self.btn_copy_row.clicked.connect(self._copy_16_bytes)
        insp_lay.addWidget(self.btn_copy_row)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("HexKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #HexKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #HexKPI QLabel { border: none; background: transparent; }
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

    def load_file(self, file_path: str) -> None:
        self._last_search_pos = -1
        self.canvas.load_file(file_path)
        if self.canvas.file_size > 0:
            self.left_stack.setCurrentWidget(self.left_stack.widget(0))
            size_mb = self.canvas.file_size / (1024 * 1024)
            size_str = f"{size_mb:.2f} MB" if size_mb >= 1.0 else f"{self.canvas.file_size / 1024:.1f} KB"
            self.kpi_size[1].setText(size_str)
            self.kpi_size[2].setText(f"{self.canvas.file_size:,} bytes")

            hdr = self.canvas.read_bytes_at(0, 4)
            hdr_hex = hdr.hex(" ").upper() if hdr else "—"
            if hdr == b"\x7fELF":
                self.kpi_magic[1].setText("ELF Magic")
            elif hdr[:2] == b"MZ":
                self.kpi_magic[1].setText("PE / MZ")
            else:
                self.kpi_magic[1].setText(hdr_hex)
            self.kpi_magic[2].setText(hdr_hex)
            self.btn_copy_off.setEnabled(True)
            self.btn_copy_row.setEnabled(True)
        else:
            self.left_stack.setCurrentWidget(self.empty_state)
            self.kpi_size[1].setText("0 B")
            self.kpi_size[2].setText("0 bytes mapped")
            self.btn_copy_off.setEnabled(False)
            self.btn_copy_row.setEnabled(False)

    def _on_byte_selected(self, offset: int) -> None:
        self.byte_selected.emit(offset)
        raw = self.canvas.read_bytes_at(offset, 8)
        if not raw:
            return
        b0 = raw[0]
        i8 = struct.unpack("b", raw[:1])[0]
        ch = chr(b0) if 32 <= b0 <= 126 else "non-printable"

        self.kpi_off[1].setText(f"0x{offset:08X}")
        self.kpi_off[2].setText(f"Row {offset // BYTES_PER_ROW} · Col {offset % BYTES_PER_ROW}")
        self.kpi_val[1].setText(f"0x{b0:02X} ({b0})")
        self.kpi_val[2].setText(f"ASCII: {ch}")

        self.lbl_insp_off.setText(f"0x{offset:08X}")
        self.insp_fields["hex_bin"].setText(f"0x{b0:02X} · {b0:08b}")
        self.insp_fields["ascii"].setText(f"'{chr(b0)}'" if 32 <= b0 <= 126 else "—")
        self.insp_fields["u8"].setText(f"{b0} / {i8}")
        self.insp_fields["u16"].setText(str(struct.unpack("<H", raw[:2])[0]) if len(raw) >= 2 else "—")
        self.insp_fields["u32"].setText(f"0x{struct.unpack('<I', raw[:4])[0]:08X}" if len(raw) >= 4 else "—")
        self.insp_fields["u64"].setText(f"0x{struct.unpack('<Q', raw[:8])[0]:016X}" if len(raw) >= 8 else "—")

    def _on_jump_clicked(self) -> None:
        text = self.txt_goto.text().strip()
        if not text:
            return
        try:
            offset = int(text, 16) if text.lower().startswith("0x") else int(text, 16 if any(c in "abcdef" for c in text.lower()) else 10)
            self.canvas.jump_to_offset(offset)
        except ValueError:
            QMessageBox.warning(self, "Invalid Offset", "Please enter a valid numeric or hex offset (e.g. 0x1000).")

    def _on_find_next(self) -> None:
        if not self.canvas.mmap_obj or self.canvas.file_size == 0:
            return
        query = self.txt_find.text().strip()
        if not query:
            return

        # Try hex byte pattern first if spaces or valid even-length hex
        pattern: Optional[bytes] = None
        cleaned = query.replace(" ", "").replace("0x", "")
        if len(cleaned) >= 2 and len(cleaned) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
            try:
                pattern = bytes.fromhex(cleaned)
            except ValueError:
                pattern = None
        if pattern is None:
            pattern = query.encode("utf-8", errors="ignore")
        if not pattern:
            return

        start = self._last_search_pos + 1 if self._last_search_pos >= 0 else 0
        idx = self.canvas.mmap_obj.find(pattern, start)
        if idx == -1 and start > 0:
            idx = self.canvas.mmap_obj.find(pattern, 0)
        if idx != -1:
            self._last_search_pos = idx
            self.canvas.jump_to_offset(idx)
        else:
            QMessageBox.information(self, "Not Found", f"Pattern '{query}' was not found in the binary.")

    def _copy_offset(self) -> None:
        if self.canvas.selected_offset is not None:
            QApplication.clipboard().setText(f"0x{self.canvas.selected_offset:08X}")

    def _copy_16_bytes(self) -> None:
        if self.canvas.selected_offset is not None:
            raw = self.canvas.read_bytes_at(self.canvas.selected_offset, 16)
            if raw:
                QApplication.clipboard().setText(raw.hex(" ").upper())
