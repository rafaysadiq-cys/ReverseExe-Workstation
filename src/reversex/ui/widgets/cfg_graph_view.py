"""
ReverseExe Interactive Control Flow Graph (CFG) Widget (Tab 7)
Renders partitioned basic blocks in a layered branching graph with
true/false/fallthrough Bezier edges, syntax-colored block nodes,
KPI summary strip, unified 4-column layout, and Selected Block Inspector.
"""

import re
from collections import deque
from typing import List, Dict, Any, Optional, Tuple
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGraphicsView,
    QGraphicsScene,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsPolygonItem,
    QLabel,
    QFrame,
    QSizePolicy,
    QStackedWidget,
    QGridLayout,
    QTextEdit,
    QApplication,
)
from PySide6.QtGui import (
    QPainter,
    QColor,
    QPen,
    QBrush,
    QFont,
    QPainterPath,
    QPolygonF,
    QWheelEvent,
)
from PySide6.QtCore import Qt, QRectF, QPointF, Signal, QTimer

from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.empty_state import EmptyStateWidget


_HEX_TARGET_RE = re.compile(r"0x([0-9a-fA-F]+)")
_COND_JUMPS = {
    "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
    "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno",
    "beq", "bne", "bgt", "blt", "cbz", "cbnz",
}


class BasicBlockNode(QGraphicsItem):
    """Custom rounded basic-block card with syntax-colored disassembly lines."""

    def __init__(self, block_data: Dict[str, Any], on_select=None, parent=None):
        super().__init__(parent)
        self.block_data = block_data
        self._on_select = on_select
        self._selected = False
        self.font_code = QFont("Consolas", 9)
        self.font_bold = QFont("Consolas", 9, QFont.Bold)
        self.font_hdr = QFont("Segoe UI", 9, QFont.Bold)

        self.setZValue(10)
        self.setFlag(QGraphicsItem.ItemIsSelectable, True)
        self.setCursor(Qt.PointingHandCursor)

        insns = block_data.get("instructions", [])
        self._line_h = 18.0
        self._header_h = 26.0
        max_w = 320.0
        for insn in insns:
            line = f"0x{insn.get('address', 0):06X}  {insn.get('mnemonic', ''):<7} {insn.get('op_str', '')}"
            max_w = max(max_w, min(490.0, len(line) * 7.6 + 28.0))

        self._width = max_w
        self._height = max(62.0, self._header_h + len(insns) * self._line_h + 16.0)

    def boundingRect(self) -> QRectF:
        return QRectF(0, 0, self._width, self._height)

    def set_selected_visual(self, selected: bool) -> None:
        self._selected = selected
        self.update()

    def mousePressEvent(self, event) -> None:
        super().mousePressEvent(event)
        if self._on_select:
            self._on_select(self)

    def paint(self, painter: QPainter, option, widget=None) -> None:
        painter.setRenderHint(QPainter.Antialiasing, True)
        rect = self.boundingRect()

        # Card body
        border_color = QColor("#D3DAD9") if self._selected else QColor("#565664")
        border_width = 2.0 if self._selected else 1.2
        painter.setPen(QPen(border_color, border_width))
        painter.setBrush(QBrush(QColor("#44444E")))
        painter.drawRoundedRect(rect, 8, 8)

        # Header clip path (top rounded corners cleanly clipped to card rect)
        card_path = QPainterPath()
        card_path.addRoundedRect(rect, 8, 8)
        painter.save()
        painter.setClipPath(card_path)
        painter.setPen(Qt.NoPen)
        hdr_color = QColor("#856A6A") if self._selected else QColor("#715A5A")
        painter.fillRect(QRectF(0, 0, self._width, self._header_h), hdr_color)
        painter.restore()

        # Header text
        blk_id = self.block_data.get("block_id", 0)
        start_addr = self.block_data.get("start_address", 0)
        insns = self.block_data.get("instructions", [])
        painter.setFont(self.font_hdr)
        painter.setPen(QColor("#FFFFFF"))
        painter.drawText(
            QRectF(12, 0, self._width - 75, self._header_h),
            Qt.AlignVCenter | Qt.AlignLeft,
            f"Block_{blk_id}  [0x{start_addr:08X}]",
        )
        painter.setPen(QColor("#D3DAD9"))
        painter.drawText(
            QRectF(self._width - 70, 0, 58, self._header_h),
            Qt.AlignVCenter | Qt.AlignRight,
            f"{len(insns)} insns",
        )

        # Instructions
        y = self._header_h + 8.0
        for insn in insns:
            addr_s = f"0x{insn.get('address', 0):06X}"
            mnem = insn.get("mnemonic", "")
            ops = insn.get("op_str", "")
            ml = mnem.lower()

            painter.setFont(self.font_code)
            painter.setPen(QColor("#9FA8A7"))
            painter.drawText(QRectF(12, y, 76, self._line_h), Qt.AlignVCenter | Qt.AlignLeft, addr_s)

            if insn.get("is_call") or ml == "call":
                m_color = QColor("#D08770")
                painter.setFont(self.font_bold)
            elif insn.get("is_branch") or ml.startswith("j"):
                m_color = QColor("#EBCB8B")
                painter.setFont(self.font_bold)
            elif insn.get("is_ret") or ml in ("ret", "retn", "syscall"):
                m_color = QColor("#8FBC8F")
                painter.setFont(self.font_bold)
            else:
                m_color = QColor("#FFFFFF")
                painter.setFont(self.font_code)

            painter.setPen(m_color)
            painter.drawText(QRectF(92, y, 68, self._line_h), Qt.AlignVCenter | Qt.AlignLeft, mnem)

            painter.setFont(self.font_code)
            painter.setPen(QColor("#D3DAD9"))
            painter.drawText(QRectF(164, y, self._width - 174, self._line_h), Qt.AlignVCenter | Qt.AlignLeft, ops)
            y += self._line_h


class CFGGraphicsView(QGraphicsView):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setRenderHint(QPainter.Antialiasing)
        self.setRenderHint(QPainter.SmoothPixmapTransform)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setBackgroundBrush(QBrush(QColor("#37353E")))
        self.setFrameShape(QFrame.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)

    def drawBackground(self, painter: QPainter, rect: QRectF):
        painter.fillRect(rect, QColor("#37353E"))
        grid_size = 48
        painter.setPen(QPen(QColor(68, 68, 78, 90), 1))

        left = int(rect.left()) - (int(rect.left()) % grid_size)
        top = int(rect.top()) - (int(rect.top()) % grid_size)

        x = left
        while x < rect.right():
            painter.drawLine(x, int(rect.top()), x, int(rect.bottom()))
            x += grid_size

        y = top
        while y < rect.bottom():
            painter.drawLine(int(rect.left()), y, int(rect.right()), y)
            y += grid_size

    def wheelEvent(self, event: QWheelEvent) -> None:
        zoom_factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        self.scale(zoom_factor, zoom_factor)


class CFGGraphWidget(QWidget):
    block_inspected = Signal(int)  # Optional signal for block start address

    def __init__(self, parent=None):
        super().__init__(parent)
        self.blocks: List[Dict[str, Any]] = []
        self._nodes: List[BasicBlockNode] = []
        self._edges: List[Tuple[int, int, str]] = []
        self._selected_node: Optional[BasicBlockNode] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Control Flow Graph")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)

        lbl_legend = QLabel("True: Green  ·  False: Coral  ·  Jump: Gold  ·  Fallthrough: Slate")
        lbl_legend.setStyleSheet("color: #9FA8A7; font-size: 11px; margin-left: 8px;")
        top_bar.addWidget(lbl_legend)
        top_bar.addStretch()

        self.txt_find = PillSearchInput("Find block or 0xaddr...", self)
        self.txt_find.setFixedWidth(195)
        self.txt_find.returnPressed.connect(self._find_and_center_block)
        top_bar.addWidget(self.txt_find)

        btn_fit = PillButton("Fit View", self, is_primary=False)
        btn_fit.setFixedHeight(28)
        btn_fit.clicked.connect(self._fit_view)
        top_bar.addWidget(btn_fit)

        self.btn_zoom_in = PillButton("Zoom +", self, is_primary=False)
        self.btn_zoom_in.setFixedHeight(28)
        self.btn_zoom_in.clicked.connect(self._zoom_in)
        top_bar.addWidget(self.btn_zoom_in)

        self.btn_zoom_out = PillButton("Zoom -", self, is_primary=False)
        self.btn_zoom_out.setFixedHeight(28)
        self.btn_zoom_out.clicked.connect(self._zoom_out)
        top_bar.addWidget(self.btn_zoom_out)

        self.btn_reset = PillButton("Reset 100%", self, is_primary=False)
        self.btn_reset.setFixedHeight(28)
        self.btn_reset.clicked.connect(self._reset_zoom)
        top_bar.addWidget(self.btn_reset)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_blocks = self._make_kpi("BASIC BLOCKS", "0", "Partitioned nodes")
        self.kpi_edges = self._make_kpi("CONTROL EDGES", "0", "Branches & fallthroughs")
        self.kpi_cond = self._make_kpi("DECISION POINTS", "0", "Conditional branches")
        self.kpi_exit = self._make_kpi("EXIT BLOCKS", "0", "Returns & halts")
        for col, card in enumerate((self.kpi_blocks[0], self.kpi_edges[0], self.kpi_cond[0], self.kpi_exit[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Canvas / Empty State (Columns 0..2)
        canvas_wrap = QFrame()
        canvas_wrap.setObjectName("CFGCanvasWrap")
        canvas_wrap.setStyleSheet("""
            #CFGCanvasWrap {
                background-color: #37353E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
        """)
        cw_lay = QVBoxLayout(canvas_wrap)
        cw_lay.setContentsMargins(2, 2, 2, 2)

        self.scene = QGraphicsScene(self)
        self.view = CFGGraphicsView(self)
        self.view.setScene(self.scene)
        cw_lay.addWidget(self.view)

        self.empty_state = EmptyStateWidget(
            title="No Control Flow Graph",
            subtitle="Open a binary or select a function in Functions & Symbols to visualize its basic blocks.",
            action_text="",
            parent=self,
        )

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(canvas_wrap)
        self.left_stack.addWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Selected Block Inspector (Column 3)
        self.inspector = QFrame()
        self.inspector.setObjectName("CFGInspector")
        self.inspector.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector.setMinimumWidth(220)
        self.inspector.setStyleSheet("""
            #CFGInspector {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #CFGInspector QLabel { border: none; background: transparent; }
        """)
        insp_lay = QVBoxLayout(self.inspector)
        insp_lay.setContentsMargins(16, 14, 16, 14)
        insp_lay.setSpacing(10)

        lbl_insp = QLabel("SELECTED BLOCK")
        lbl_insp.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_lay.addWidget(lbl_insp)

        self.lbl_insp_name = QLabel("Click a block")
        self.lbl_insp_name.setWordWrap(True)
        self.lbl_insp_name.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700; font-family: Consolas;")
        insp_lay.addWidget(self.lbl_insp_name)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("start_va", "Start VA"),
            ("end_va", "End VA"),
            ("insns", "Instructions"),
            ("term", "Terminator"),
            ("edges", "Outgoing"),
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

        lbl_code = QLabel("BLOCK DISASSEMBLY")
        lbl_code.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 4px;")
        insp_lay.addWidget(lbl_code)

        self.txt_block_asm = QTextEdit()
        self.txt_block_asm.setReadOnly(True)
        self.txt_block_asm.setPlaceholderText("Click any block node in the graph to inspect its instructions...")
        self.txt_block_asm.setStyleSheet("""
            QTextEdit {
                background-color: #37353E;
                color: #D3DAD9;
                border: 1px solid #565664;
                border-radius: 6px;
                padding: 8px;
                font-family: Consolas;
                font-size: 11px;
            }
        """)
        insp_lay.addWidget(self.txt_block_asm, 1)

        self.btn_center = PillButton("Center on Block", self, is_primary=True)
        self.btn_center.setFixedHeight(32)
        self.btn_center.setEnabled(False)
        self.btn_center.clicked.connect(self._center_selected_block)
        insp_lay.addWidget(self.btn_center)

        self.btn_copy_blk = PillButton("Copy Block ASM", self, is_primary=False)
        self.btn_copy_blk.setFixedHeight(32)
        self.btn_copy_blk.setEnabled(False)
        self.btn_copy_blk.clicked.connect(self._copy_selected_block)
        insp_lay.addWidget(self.btn_copy_blk)

        grid.addWidget(self.inspector, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("CFGKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #CFGKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #CFGKPI QLabel { border: none; background: transparent; }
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

    def _zoom_in(self) -> None:
        self.view.scale(1.2, 1.2)

    def _zoom_out(self) -> None:
        self.view.scale(0.8, 0.8)

    def _reset_zoom(self) -> None:
        self.view.resetTransform()

    def _fit_view(self) -> None:
        if not self._nodes:
            return
        self.view.fitInView(self.scene.itemsBoundingRect().adjusted(-30, -30, 30, 30), Qt.KeepAspectRatio)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._nodes:
            QTimer.singleShot(0, self._fit_view)

    def _resolve_edges(self, blocks: List[Dict[str, Any]]) -> List[Tuple[int, int, str]]:
        """Resolves real control-flow edges (true, false, jump, fallthrough) between blocks."""
        addr_to_idx: Dict[int, int] = {}
        for idx, blk in enumerate(blocks):
            addr_to_idx[blk.get("start_address", 0)] = idx

        edges: List[Tuple[int, int, str]] = []
        for idx, blk in enumerate(blocks):
            term = blk.get("terminator", "").lower()
            insns = blk.get("instructions", [])
            last_ops = insns[-1].get("op_str", "") if insns else ""

            target_idx: Optional[int] = None
            m = _HEX_TARGET_RE.search(last_ops)
            if m:
                try:
                    t_addr = int(m.group(1), 16)
                    target_idx = addr_to_idx.get(t_addr)
                    if target_idx is None:
                        for b_i, b in enumerate(blocks):
                            if b.get("start_address", 0) <= t_addr <= b.get("end_address", 0):
                                target_idx = b_i
                                break
                except ValueError:
                    target_idx = None

            if term in _COND_JUMPS:
                if target_idx is not None:
                    edges.append((idx, target_idx, "true"))
                if idx + 1 < len(blocks):
                    edges.append((idx, idx + 1, "false"))
            elif term == "jmp":
                if target_idx is not None:
                    edges.append((idx, target_idx, "jump"))
            elif term in ("ret", "retn", "hlt"):
                continue
            else:
                if idx + 1 < len(blocks):
                    edges.append((idx, idx + 1, "fallthrough"))
        return edges

    def render_blocks(self, blocks: List[Dict[str, Any]]) -> None:
        """Lays out basic blocks in a layered branching hierarchy with Bezier edges."""
        self.scene.clear()
        self.blocks = blocks or []
        self._nodes = []
        self._edges = []
        self._selected_node = None

        if not self.blocks:
            self.kpi_blocks[1].setText("0")
            self.kpi_edges[1].setText("0")
            self.kpi_cond[1].setText("0")
            self.kpi_exit[1].setText("0")
            self._clear_inspector()
            self.left_stack.setCurrentWidget(self.empty_state)
            return

        self.left_stack.setCurrentWidget(self.left_stack.widget(0))
        self._edges = self._resolve_edges(self.blocks)

        cond_cnt = sum(1 for b in self.blocks if b.get("terminator", "").lower() in _COND_JUMPS)
        exit_cnt = sum(1 for b in self.blocks if b.get("terminator", "").lower() in ("ret", "retn", "hlt"))
        self.kpi_blocks[1].setText(f"{len(self.blocks):,}")
        self.kpi_edges[1].setText(f"{len(self._edges):,}")
        self.kpi_cond[1].setText(f"{cond_cnt:,}")
        self.kpi_exit[1].setText(f"{exit_cnt:,}")

        # Build nodes
        for blk in self.blocks:
            node = BasicBlockNode(blk, on_select=self._on_node_selected)
            self._nodes.append(node)

        # Group blocks into connected components so independent routines sit side-by-side
        undirected: Dict[int, List[int]] = {i: [] for i in range(len(self.blocks))}
        adj: Dict[int, List[int]] = {i: [] for i in range(len(self.blocks))}
        for src, dst, _ in self._edges:
            adj[src].append(dst)
            undirected[src].append(dst)
            undirected[dst].append(src)

        visited_comp = set()
        components: List[List[int]] = []
        for i in range(len(self.blocks)):
            if i in visited_comp:
                continue
            comp = []
            q = deque([i])
            visited_comp.add(i)
            while q:
                u = q.popleft()
                comp.append(u)
                for v in undirected[u]:
                    if v not in visited_comp:
                        visited_comp.add(v)
                        q.append(v)
            components.append(sorted(comp))

        # Layout each component as its own layered tree, placed side-by-side horizontally
        h_gap = 48.0
        v_gap = 60.0
        comp_gap = 120.0
        comp_x_offset = 40.0
        node_layer: Dict[int, int] = {}
        comp_bounds: Dict[int, Tuple[float, float]] = {}

        for comp in components:
            root = comp[0]
            layers: Dict[int, int] = {root: 0}
            q = deque([root])
            while q:
                u = q.popleft()
                for v in adj.get(u, []):
                    if v not in layers:
                        layers[v] = layers[u] + 1
                        q.append(v)
            max_lyr = max(layers.values(), default=0)
            for b_idx in comp:
                if b_idx not in layers:
                    max_lyr += 1
                    layers[b_idx] = max_lyr
            node_layer.update(layers)

            by_layer: Dict[int, List[int]] = {}
            for b_idx in comp:
                by_layer.setdefault(layers[b_idx], []).append(b_idx)

            comp_max_row_w = max(
                sum(self._nodes[i]._width for i in row_ids) + h_gap * max(0, len(row_ids) - 1)
                for row_ids in by_layer.values()
            )
            comp_left_x = comp_x_offset
            comp_right_x = comp_x_offset + comp_max_row_w
            comp_center_x = comp_x_offset + comp_max_row_w / 2.0
            for b_idx in comp:
                comp_bounds[b_idx] = (comp_left_x, comp_right_x)

            curr_y = 40.0
            for lyr in sorted(by_layer.keys()):
                row_ids = by_layer[lyr]
                row_w = sum(self._nodes[i]._width for i in row_ids) + h_gap * max(0, len(row_ids) - 1)
                curr_x = comp_center_x - row_w / 2.0
                row_h = 0.0
                for i in row_ids:
                    n = self._nodes[i]
                    n.setPos(curr_x, curr_y)
                    self.scene.addItem(n)
                    curr_x += n._width + h_gap
                    row_h = max(row_h, n._height)
                curr_y += row_h + v_gap

            comp_x_offset += comp_max_row_w + comp_gap

        # Count outgoing and incoming edges per node to separate ports cleanly
        out_counts: Dict[int, int] = {}
        in_edges_for: Dict[int, List[Tuple[int, str]]] = {}
        for src, dst, kind in self._edges:
            out_counts[src] = out_counts.get(src, 0) + 1
            in_edges_for.setdefault(dst, []).append((src, kind))

        # Order incoming ports left-to-right by source X (or false before true when same source)
        in_port_ratio: Dict[Tuple[int, int, str], float] = {}
        for dst, lst in in_edges_for.items():
            lst_sorted = sorted(
                lst,
                key=lambda item: (
                    self._nodes[item[0]].pos().x() + self._nodes[item[0]]._width * (0.65 if item[1] == "true" else 0.35),
                    0 if item[1] != "true" else 1,
                ),
            )
            total_in = len(lst_sorted)
            for idx_in, (src, kind) in enumerate(lst_sorted):
                if total_in == 1:
                    ratio = 0.50
                else:
                    span = min(0.50, 0.20 * (total_in - 1))
                    ratio = (0.50 - span / 2.0) + (span * idx_in / max(1, total_in - 1))
                in_port_ratio[(src, dst, kind)] = ratio

        # Draw non-overlapping rounded orthogonal edges (IDA/Binary Ninja style)
        edge_colors = {
            "true": QColor("#8FBC8F"),
            "false": QColor("#D08770"),
            "jump": QColor("#EBCB8B"),
            "fallthrough": QColor("#9FA8A7"),
        }
        back_lane_right = 0
        back_lane_left = 0
        for edge_idx, (src, dst, kind) in enumerate(self._edges):
            n1 = self._nodes[src]
            n2 = self._nodes[dst]
            color = edge_colors.get(kind, QColor("#9FA8A7"))

            if out_counts.get(src, 1) > 1:
                out_ratio = 0.65 if kind == "true" else 0.35
            else:
                out_ratio = 0.50
            in_ratio = in_port_ratio.get((src, dst, kind), 0.50)

            p1 = QPointF(n1.pos().x() + n1._width * out_ratio, n1.pos().y() + n1._height)
            p2 = QPointF(n2.pos().x() + n2._width * in_ratio, n2.pos().y())
            p2_stem = QPointF(p2.x(), p2.y() - 6.0)

            layer_diff = node_layer.get(dst, 0) - node_layer.get(src, 0)
            path = QPainterPath(p1)

            if layer_diff == 1 and p2_stem.y() > p1.y() + 8.0:
                # Clean rounded orthogonal step between adjacent layers
                if abs(p1.x() - p2_stem.x()) < 2.0:
                    path.lineTo(p2_stem)
                else:
                    mid_y = (p1.y() + p2_stem.y()) * 0.5 + ((edge_idx % 3) - 1) * 5.0
                    pts = [
                        p1,
                        QPointF(p1.x(), mid_y),
                        QPointF(p2_stem.x(), mid_y),
                        p2_stem,
                    ]
                    self._trace_rounded_polyline(path, pts, radius=9.0)
            elif layer_diff == 0 and abs(n1.pos().y() - n2.pos().y()) < 10.0:
                # Same-layer horizontal neighbor: route cleanly through the gap between them
                if n2.pos().x() > n1.pos().x() + n1._width:
                    gap_x = (n1.pos().x() + n1._width + n2.pos().x()) * 0.5
                elif n1.pos().x() > n2.pos().x() + n2._width:
                    gap_x = (n2.pos().x() + n2._width + n1.pos().x()) * 0.5
                else:
                    gap_x = n2.pos().x() - 24.0
                drop_y = p1.y() + 18.0
                entry_y = p2.y() - 18.0
                pts = [
                    p1,
                    QPointF(p1.x(), drop_y),
                    QPointF(gap_x, drop_y),
                    QPointF(gap_x, entry_y),
                    QPointF(p2.x(), entry_y),
                    p2_stem,
                ]
                self._trace_rounded_polyline(path, pts, radius=9.0)
            else:
                # Skip-layer or back-edge: route cleanly around outer component gutter
                c_left, c_right = comp_bounds.get(src, (n1.pos().x(), n1.pos().x() + n1._width))
                if kind == "true" or p2.x() >= p1.x():
                    back_lane_right += 1
                    lane_x = c_right + 22.0 + ((back_lane_right - 1) % 6) * 14.0
                else:
                    back_lane_left += 1
                    lane_x = c_left - 22.0 - ((back_lane_left - 1) % 6) * 14.0

                drop_y = p1.y() + 18.0 + ((back_lane_right + back_lane_left) % 3) * 4.0
                entry_y = p2.y() - 20.0 - ((back_lane_right + back_lane_left) % 3) * 4.0
                pts = [
                    p1,
                    QPointF(p1.x(), drop_y),
                    QPointF(lane_x, drop_y),
                    QPointF(lane_x, entry_y),
                    QPointF(p2.x(), entry_y),
                    p2_stem,
                ]
                self._trace_rounded_polyline(path, pts, radius=10.0)

            edge_item = QGraphicsPathItem(path)
            edge_item.setZValue(2)
            edge_item.setPen(QPen(color, 1.8, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
            self.scene.addItem(edge_item)

            # Sleek tapered arrowhead at p2
            arrow = QPolygonF([
                p2,
                QPointF(p2.x() - 4.5, p2.y() - 8.5),
                QPointF(p2.x(), p2.y() - 6.0),
                QPointF(p2.x() + 4.5, p2.y() - 8.5),
            ])
            arrow_item = QGraphicsPolygonItem(arrow)
            arrow_item.setZValue(3)
            arrow_item.setBrush(QBrush(color))
            arrow_item.setPen(Qt.NoPen)
            self.scene.addItem(arrow_item)

        self.view.resetTransform()
        self._on_node_selected(self._nodes[0])
        self.view.centerOn(self._nodes[0])

    @staticmethod
    def _trace_rounded_polyline(path: QPainterPath, pts: List[QPointF], radius: float = 10.0) -> None:
        """Traces a polyline through pts with smooth rounded corners."""
        if len(pts) < 2:
            return
        for i in range(1, len(pts) - 1):
            p_prev, p_curr, p_next = pts[i - 1], pts[i], pts[i + 1]
            v1 = QPointF(p_curr.x() - p_prev.x(), p_curr.y() - p_prev.y())
            v2 = QPointF(p_next.x() - p_curr.x(), p_next.y() - p_curr.y())
            len1 = (v1.x() ** 2 + v1.y() ** 2) ** 0.5
            len2 = (v2.x() ** 2 + v2.y() ** 2) ** 0.5
            if len1 < 1e-3 or len2 < 1e-3:
                path.lineTo(p_curr)
                continue
            r = min(radius, len1 * 0.45, len2 * 0.45)
            p_enter = QPointF(p_curr.x() - (v1.x() / len1) * r, p_curr.y() - (v1.y() / len1) * r)
            p_exit = QPointF(p_curr.x() + (v2.x() / len2) * r, p_curr.y() + (v2.y() / len2) * r)
            path.lineTo(p_enter)
            path.quadTo(p_curr, p_exit)
        path.lineTo(pts[-1])

    def _clear_inspector(self) -> None:
        self.lbl_insp_name.setText("Click a block")
        for lv in self.insp_fields.values():
            lv.setText("—")
        self.txt_block_asm.clear()
        self.btn_center.setEnabled(False)
        self.btn_copy_blk.setEnabled(False)

    def _on_node_selected(self, node: BasicBlockNode) -> None:
        if self._selected_node and self._selected_node is not node:
            self._selected_node.set_selected_visual(False)
        self._selected_node = node
        node.set_selected_visual(True)

        blk = node.block_data
        blk_id = blk.get("block_id", 0)
        insns = blk.get("instructions", [])
        out_edges = [
            f"{kind}: Block_{dst}" for src, dst, kind in self._edges if src == blk_id
        ]

        self.lbl_insp_name.setText(f"Block_{blk_id}")
        self.insp_fields["start_va"].setText(f"0x{blk.get('start_address', 0):08X}")
        self.insp_fields["end_va"].setText(f"0x{blk.get('end_address', 0):08X}")
        self.insp_fields["insns"].setText(str(len(insns)))
        self.insp_fields["term"].setText(blk.get("terminator", "sequential"))
        self.insp_fields["edges"].setText("\n".join(out_edges) if out_edges else "Terminal (None)")

        asm_lines = [
            f"0x{i.get('address', 0):08X}  {i.get('mnemonic', ''):<7} {i.get('op_str', '')}"
            for i in insns
        ]
        self.txt_block_asm.setPlainText("\n".join(asm_lines))
        self.btn_center.setEnabled(True)
        self.btn_copy_blk.setEnabled(True)

    def _center_selected_block(self) -> None:
        if self._selected_node:
            self.view.centerOn(self._selected_node)

    def _copy_selected_block(self) -> None:
        txt = self.txt_block_asm.toPlainText()
        if txt:
            QApplication.clipboard().setText(txt)

    def _find_and_center_block(self) -> None:
        q = self.txt_find.text().strip().lower()
        if not q or not self._nodes:
            return
        for node in self._nodes:
            blk = node.block_data
            bid = f"block_{blk.get('block_id', 0)}"
            start_hex = f"0x{blk.get('start_address', 0):08x}"
            if q in bid or q in start_hex:
                self._on_node_selected(node)
                self.view.centerOn(node)
                return
