"""
ReverseExe Interactive Call & Dependency Graph View (Tab 8)
Visualizes real call relationships between discovered functions, call targets,
and detected APIs/syscalls with accent-bar nodes, Tree & Radial Network layouts,
KPI summary cards, unified 4-column alignment, and Selected Node Inspector.
"""

import math
import re
from collections import deque
from typing import List, Dict, Any, Optional, Set, Tuple
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGraphicsView,
    QGraphicsScene,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsPolygonItem,
    QPushButton,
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

from reversex.ui.components.pill_search import PillSearchInput
from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.empty_state import EmptyStateWidget


_HEX_TARGET_RE = re.compile(r"0x([0-9a-fA-F]+)")


class DraggableNodeItem(QGraphicsItem):
    """Modern rounded graph node with a semantic left accent bar."""

    def __init__(
        self,
        node_id: str,
        label: str,
        sublabel: str,
        node_type: str,
        meta: Dict[str, Any],
        x: float = 0.0,
        y: float = 0.0,
        parent_widget=None,
    ):
        super().__init__()
        self.node_id = node_id
        self.label_text = label
        self.sublabel_text = sublabel
        self.node_type = node_type  # "ENTRY" | "FUNCTION" | "TARGET" | "API" | "VULN"
        self.meta = meta
        self.parent_widget = parent_widget
        self._selected = False

        self._width = 216.0
        self._height = 50.0
        self.setPos(x, y)
        self.setZValue(10)

        self.setFlag(QGraphicsItem.ItemIsMovable, True)
        self.setFlag(QGraphicsItem.ItemIsSelectable, True)
        self.setFlag(QGraphicsItem.ItemSendsGeometryChanges, True)
        self.setCursor(Qt.PointingHandCursor)

        self.edges: List["NodeEdgeItem"] = []

    def boundingRect(self) -> QRectF:
        return QRectF(0, 0, self._width, self._height)

    def set_selected_visual(self, selected: bool) -> None:
        self._selected = selected
        self.update()

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        if self.parent_widget:
            self.parent_widget.on_node_clicked(self)

    def itemChange(self, change, value):
        if change == QGraphicsItem.ItemPositionHasChanged:
            for edge in self.edges:
                edge.update_position()
        return super().itemChange(change, value)

    def paint(self, painter: QPainter, option, widget=None) -> None:
        painter.setRenderHint(QPainter.Antialiasing, True)
        rect = self.boundingRect()

        accent_map = {
            "ENTRY": QColor("#D08770"),
            "VULN": QColor("#D08770"),
            "API": QColor("#8FBC8F"),
            "TARGET": QColor("#EBCB8B"),
            "FUNCTION": QColor("#9FA8A7"),
        }
        accent = accent_map.get(self.node_type, QColor("#9FA8A7"))
        bg = QColor("#4C4146") if self.node_type == "ENTRY" else QColor("#44444E")
        border = QColor("#D3DAD9") if self._selected else QColor("#565664")

        painter.setPen(QPen(border, 2.0 if self._selected else 1.2))
        painter.setBrush(QBrush(bg))
        painter.drawRoundedRect(rect, 8, 8)

        # Left accent bar clipped cleanly inside card
        card_path = QPainterPath()
        card_path.addRoundedRect(rect, 8, 8)
        painter.save()
        painter.setClipPath(card_path)
        painter.fillRect(QRectF(0, 0, 5, self._height), accent)
        painter.restore()

        fm_title = painter.fontMetrics()
        painter.setFont(QFont("Consolas", 9, QFont.Bold))
        painter.setPen(QColor("#FFFFFF"))
        elided_title = painter.fontMetrics().elidedText(self.label_text, Qt.ElideRight, int(self._width - 24))
        painter.drawText(
            QRectF(14, 6, self._width - 24, 18),
            Qt.AlignVCenter | Qt.AlignLeft,
            elided_title,
        )

        painter.setFont(QFont("Segoe UI", 8))
        painter.setPen(QColor("#B8C0BF"))
        elided_sub = painter.fontMetrics().elidedText(self.sublabel_text, Qt.ElideRight, int(self._width - 24))
        painter.drawText(
            QRectF(14, 25, self._width - 24, 16),
            Qt.AlignVCenter | Qt.AlignLeft,
            elided_sub,
        )


class NodeEdgeItem(QGraphicsPathItem):
    """Clean Mermaid-style rounded orthogonal pipe with tapered arrowhead."""

    def __init__(self, source_node: DraggableNodeItem, target_node: DraggableNodeItem, edge_kind: str = "call", lane_idx: int = 0):
        super().__init__()
        self.source = source_node
        self.target = target_node
        self.edge_kind = edge_kind
        self.lane_idx = lane_idx
        self.source.edges.append(self)
        self.target.edges.append(self)

        if edge_kind == "vuln":
            self._color = QColor("#D08770")
        elif edge_kind == "api":
            self._color = QColor("#8FBC8F")
        else:
            self._color = QColor("#9FA8A7")

        self.setPen(QPen(self._color, 1.6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        self.setBrush(Qt.NoBrush)
        self.setZValue(2)

        self.arrow_item = QGraphicsPolygonItem(self)
        self.arrow_item.setBrush(QBrush(self._color))
        self.arrow_item.setPen(Qt.NoPen)
        self.arrow_item.setZValue(3)

        self.update_position()

    def set_highlighted(self, active: bool) -> None:
        alpha = 255 if active else 90
        c = QColor(self._color)
        c.setAlpha(alpha)
        self.setPen(QPen(c, 2.2 if active else 1.3, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        self.arrow_item.setBrush(QBrush(c))

    def update_position(self):
        p1 = QPointF(self.source.pos().x() + self.source._width, self.source.pos().y() + self.source._height / 2.0)
        p2 = QPointF(self.target.pos().x(), self.target.pos().y() + self.target._height / 2.0)
        p2_stem = QPointF(p2.x() - 6.0, p2.y())

        path = QPainterPath(p1)
        dx = p2_stem.x() - p1.x()
        lane_offset = ((self.lane_idx % 7) - 3) * 8.0

        if dx > 24.0:
            # Forward Left-to-Right Mermaid-style orthogonal step
            if abs(p1.y() - p2.y()) < 2.0:
                path.lineTo(p2_stem)
            else:
                mid_x = p1.x() + dx * 0.5 + lane_offset
                mid_x = max(p1.x() + 14.0, min(p2_stem.x() - 14.0, mid_x))
                pts = [
                    p1,
                    QPointF(mid_x, p1.y()),
                    QPointF(mid_x, p2_stem.y()),
                    p2_stem,
                ]
                self._trace_rounded(path, pts, radius=10.0)
            ux, uy = 1.0, 0.0
        else:
            # Same-column or backward edge: clean loop through right-side channel
            loop_x = max(p1.x(), self.target.pos().x() + self.target._width) + 28.0 + (self.lane_idx % 5) * 10.0
            p2_right = QPointF(self.target.pos().x() + self.target._width, p2.y())
            p2_stem = QPointF(p2_right.x() + 6.0, p2_right.y())
            pts = [
                p1,
                QPointF(loop_x, p1.y()),
                QPointF(loop_x, p2_stem.y()),
                p2_stem,
            ]
            self._trace_rounded(path, pts, radius=10.0)
            p2 = p2_right
            ux, uy = -1.0, 0.0

        self.setPath(path)

        px, py = -uy, ux
        arrow = QPolygonF([
            p2,
            QPointF(p2.x() - ux * 8.5 + px * 4.0, p2.y() - uy * 8.5 + py * 4.0),
            QPointF(p2.x() - ux * 6.0, p2.y() - uy * 6.0),
            QPointF(p2.x() - ux * 8.5 - px * 4.0, p2.y() - uy * 8.5 - py * 4.0),
        ])
        self.arrow_item.setPolygon(arrow)

    @staticmethod
    def _trace_rounded(path: QPainterPath, pts: List[QPointF], radius: float = 10.0) -> None:
        for i in range(1, len(pts) - 1):
            p_prev, p_curr, p_next = pts[i - 1], pts[i], pts[i + 1]
            v1 = QPointF(p_curr.x() - p_prev.x(), p_curr.y() - p_prev.y())
            v2 = QPointF(p_next.x() - p_curr.x(), p_next.y() - p_curr.y())
            l1 = math.hypot(v1.x(), v1.y())
            l2 = math.hypot(v2.x(), v2.y())
            if l1 < 1e-3 or l2 < 1e-3:
                path.lineTo(p_curr)
                continue
            r = min(radius, l1 * 0.45, l2 * 0.45)
            path.lineTo(QPointF(p_curr.x() - (v1.x() / l1) * r, p_curr.y() - (v1.y() / l1) * r))
            path.quadTo(p_curr, QPointF(p_curr.x() + (v2.x() / l2) * r, p_curr.y() + (v2.y() / l2) * r))
        path.lineTo(pts[-1])


class InteractiveNodeGraphView(QGraphicsView):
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

    def wheelEvent(self, event: QWheelEvent):
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        self.scale(factor, factor)


class InteractiveNodeGraphWidget(QWidget):
    node_selected = Signal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_nodes: List[DraggableNodeItem] = []
        self.all_edges: List[NodeEdgeItem] = []
        self._layout_mode: str = "Tree Layout"
        self._filter_mode: str = "All"
        self._selected_node: Optional[DraggableNodeItem] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)

        # 1. Top Header Bar
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)
        top_bar.setSpacing(10)

        lbl_title = QLabel("Interactive Call Graph")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: 700; color: #FFFFFF;")
        top_bar.addWidget(lbl_title)
        top_bar.addStretch()

        # Layout switcher + filter underline tabs
        seg_bar = QFrame()
        seg_bar.setObjectName("CallFilterBar")
        seg_bar.setStyleSheet("#CallFilterBar { background: transparent; border: none; }")
        seg_lay = QHBoxLayout(seg_bar)
        seg_lay.setContentsMargins(0, 0, 4, 0)
        seg_lay.setSpacing(0)

        self.layout_buttons: Dict[str, QPushButton] = {}
        for idx, lmode in enumerate(("Tree Layout", "Radial Network")):
            btn = QPushButton(lmode)
            btn.setCheckable(True)
            btn.setChecked(lmode == self._layout_mode)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(28)
            btn.setStyleSheet(self._tab_qss(accent="#FFFFFF"))
            btn.clicked.connect(lambda checked=False, m=lmode: self._set_layout_mode(m))
            self.layout_buttons[lmode] = btn
            seg_lay.addWidget(btn)
            if idx == 0:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        spacer = QFrame()
        spacer.setFixedWidth(18)
        spacer.setStyleSheet("background: transparent; border: none;")
        seg_lay.addWidget(spacer)

        self.filter_buttons: Dict[str, QPushButton] = {}
        modes = ["All", "Connected Only", "APIs && Syscalls"]
        for idx, label in enumerate(modes):
            mode_key = label.replace("&&", "&")
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setChecked(mode_key == "All")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(28)
            btn.setStyleSheet(self._tab_qss(accent="#D08770"))
            btn.clicked.connect(lambda checked=False, m=mode_key: self._set_filter_mode(m))
            self.filter_buttons[mode_key] = btn
            seg_lay.addWidget(btn)
            if idx < len(modes) - 1:
                sep = QFrame()
                sep.setFixedSize(1, 14)
                sep.setStyleSheet("background-color: #565664; border: none;")
                seg_lay.addWidget(sep, 0, Qt.AlignVCenter)

        top_bar.addWidget(seg_bar)

        self.txt_filter = PillSearchInput("Filter nodes...", self)
        self.txt_filter.setFixedWidth(185)
        self.txt_filter.textChanged.connect(lambda _: self._apply_filters())
        top_bar.addWidget(self.txt_filter)

        btn_zoom_in = PillButton("Zoom +", self, is_primary=False)
        btn_zoom_in.setFixedHeight(28)
        btn_zoom_in.clicked.connect(self._zoom_in)
        top_bar.addWidget(btn_zoom_in)

        btn_zoom_out = PillButton("Zoom -", self, is_primary=False)
        btn_zoom_out.setFixedHeight(28)
        btn_zoom_out.clicked.connect(self._zoom_out)
        top_bar.addWidget(btn_zoom_out)

        btn_reset = PillButton("Fit View", self, is_primary=False)
        btn_reset.setFixedHeight(28)
        btn_reset.clicked.connect(self._reset_view)
        top_bar.addWidget(btn_reset)

        btn_100 = PillButton("100%", self, is_primary=False)
        btn_100.setFixedHeight(28)
        btn_100.clicked.connect(self._zoom_100)
        top_bar.addWidget(btn_100)

        layout.addLayout(top_bar)

        # 2. Unified 4-Column Grid
        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for col in range(4):
            grid.setColumnStretch(col, 1)
        grid.setRowStretch(1, 1)

        self.kpi_nodes = self._make_kpi("GRAPH NODES", "0", "Functions & APIs")
        self.kpi_edges = self._make_kpi("CALL EDGES", "0", "Resolved call / syscall links")
        self.kpi_funcs = self._make_kpi("FUNCTIONS", "0", "Subroutines & targets")
        self.kpi_apis = self._make_kpi("EXTERNAL APIS", "0", "Imports & kernel syscalls")
        for col, card in enumerate((self.kpi_nodes[0], self.kpi_edges[0], self.kpi_funcs[0], self.kpi_apis[0])):
            card.setMinimumWidth(0)
            card.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            grid.addWidget(card, 0, col)

        # 3. Left Canvas / Empty State (Columns 0..2)
        canvas_wrap = QFrame()
        canvas_wrap.setObjectName("CallCanvasWrap")
        canvas_wrap.setStyleSheet("""
            #CallCanvasWrap {
                background-color: #37353E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
        """)
        cw_lay = QVBoxLayout(canvas_wrap)
        cw_lay.setContentsMargins(2, 2, 2, 2)

        self.scene = QGraphicsScene(self)
        self.view = InteractiveNodeGraphView(self)
        self.view.setScene(self.scene)
        cw_lay.addWidget(self.view)

        self.empty_state = EmptyStateWidget(
            title="No Call Graph Available",
            subtitle="Open a target binary to map real function calls and system API relationships.",
            action_text="",
            parent=self,
        )

        self.left_stack = QStackedWidget()
        self.left_stack.setContentsMargins(0, 0, 0, 0)
        self.left_stack.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.left_stack.addWidget(canvas_wrap)
        self.left_stack.addWidget(self.empty_state)
        grid.addWidget(self.left_stack, 1, 0, 1, 3)

        # 4. Right Selected Node Inspector (Column 3)
        self.inspector_panel = QFrame()
        self.inspector_panel.setObjectName("InspectorPanel")
        self.inspector_panel.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        self.inspector_panel.setMinimumWidth(220)
        self.inspector_panel.setStyleSheet("""
            #InspectorPanel {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #InspectorPanel QLabel { border: none; background: transparent; }
        """)
        insp_layout = QVBoxLayout(self.inspector_panel)
        insp_layout.setContentsMargins(16, 14, 16, 14)
        insp_layout.setSpacing(10)

        lbl_insp_title = QLabel("SELECTED NODE")
        lbl_insp_title.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        insp_layout.addWidget(lbl_insp_title)

        self.lbl_insp_name = QLabel("Click a node")
        self.lbl_insp_name.setWordWrap(True)
        self.lbl_insp_name.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 700; font-family: Consolas;")
        insp_layout.addWidget(self.lbl_insp_name)

        self.insp_grid = QGridLayout()
        self.insp_grid.setHorizontalSpacing(12)
        self.insp_grid.setVerticalSpacing(8)
        self.insp_fields: Dict[str, QLabel] = {}
        for r, (key, title) in enumerate([
            ("type", "Node Type"),
            ("address", "Address / VA"),
            ("in_deg", "Callers (In)"),
            ("out_deg", "Targets (Out)"),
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
        insp_layout.addLayout(self.insp_grid)

        lbl_rels = QLabel("CALL RELATIONSHIPS")
        lbl_rels.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px; margin-top: 4px;")
        insp_layout.addWidget(lbl_rels)

        self.txt_node_details = QTextEdit()
        self.txt_node_details.setReadOnly(True)
        self.txt_node_details.setPlaceholderText("Click any node in the graph to inspect real callers and call targets...")
        self.txt_node_details.setStyleSheet("""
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
        insp_layout.addWidget(self.txt_node_details, 1)

        self.btn_center = PillButton("Center on Node", self, is_primary=True)
        self.btn_center.setFixedHeight(32)
        self.btn_center.setEnabled(False)
        self.btn_center.clicked.connect(self._center_selected_node)
        insp_layout.addWidget(self.btn_center)

        self.btn_copy_node = PillButton("Copy Node Name", self, is_primary=False)
        self.btn_copy_node.setFixedHeight(32)
        self.btn_copy_node.setEnabled(False)
        self.btn_copy_node.clicked.connect(self._copy_selected_node)
        insp_layout.addWidget(self.btn_copy_node)

        grid.addWidget(self.inspector_panel, 1, 3, 1, 1)
        layout.addLayout(grid, 1)

    @staticmethod
    def _tab_qss(accent: str = "#D3DAD9") -> str:
        return f"""
            QPushButton {{
                background: transparent;
                color: #9FA8A7;
                border: none;
                border-bottom: 2px solid transparent;
                border-radius: 0px;
                padding: 4px 10px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton:checked {{
                color: #FFFFFF;
                background: transparent;
                border-bottom: 2px solid {accent};
            }}
            QPushButton:hover:!checked {{
                color: #D3DAD9;
                background: transparent;
                border-bottom: 2px solid #565664;
            }}
        """

    def _make_kpi(self, title: str, val: str, sub: str):
        card = QFrame()
        card.setObjectName("CallKPI")
        card.setFixedHeight(76)
        card.setStyleSheet("""
            #CallKPI {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #CallKPI QLabel { border: none; background: transparent; }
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

    def _set_layout_mode(self, mode: str) -> None:
        self._layout_mode = mode
        for key, btn in self.layout_buttons.items():
            btn.setChecked(key == mode)
        self.auto_organize_layout()

    def _set_filter_mode(self, mode: str) -> None:
        self._filter_mode = mode
        for key, btn in self.filter_buttons.items():
            btn.setChecked(key == mode)
        self._apply_filters()

    def _zoom_in(self):
        self.view.scale(1.2, 1.2)

    def _zoom_out(self):
        self.view.scale(0.8, 0.8)

    def _visible_bounding_rect(self) -> QRectF:
        rect = QRectF()
        for n in self.all_nodes:
            if n.isVisible():
                rect = rect.united(n.sceneBoundingRect())
        return rect

    def _reset_view(self):
        self.view.resetTransform()
        rect = self._visible_bounding_rect().adjusted(-40, -40, 40, 40)
        if not rect.isEmpty():
            self.view.fitInView(rect, Qt.KeepAspectRatio)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self.all_nodes:
            QTimer.singleShot(0, self._reset_view)

    def _zoom_100(self):
        self.view.resetTransform()
        rect = self._visible_bounding_rect()
        if not rect.isEmpty():
            self.view.centerOn(rect.center())
        elif self._selected_node:
            self.view.centerOn(self._selected_node)

    def auto_organize_layout(self):
        """Positions visible nodes cleanly using either Top-Down Call Tree or Radial Network layout."""
        visible_nodes = [n for n in self.all_nodes if n.isVisible()]
        if not visible_nodes:
            return

        if self._layout_mode == "Radial Network":
            self._layout_radial(visible_nodes)
        else:
            self._layout_tree(visible_nodes)

        for edge in self.all_edges:
            edge.update_position()

        self.view.setSceneRect(self.scene.itemsBoundingRect().adjusted(-80, -80, 80, 80))
        self._reset_view()

    def _layout_tree(self, nodes: List[DraggableNodeItem]) -> None:
        """Mermaid-style Left-to-Right (LR) flow columns with barycenter Y-ordering to minimize crossings."""
        node_set = set(nodes)
        connected = [n for n in nodes if any(e.source in node_set and e.target in node_set for e in n.edges)]
        standalone = [n for n in nodes if n not in connected]

        col_spacing = 360.0
        row_spacing = 68.0
        next_y_offset = 40.0

        if connected:
            adj: Dict[DraggableNodeItem, List[DraggableNodeItem]] = {n: [] for n in connected}
            rev: Dict[DraggableNodeItem, List[DraggableNodeItem]] = {n: [] for n in connected}
            in_deg: Dict[DraggableNodeItem, int] = {n: 0 for n in connected}
            for e in self.all_edges:
                if e.source in adj and e.target in adj:
                    adj[e.source].append(e.target)
                    rev[e.target].append(e.source)
                    in_deg[e.target] += 1

            roots = [n for n in connected if n.node_type == "ENTRY" or in_deg[n] == 0]
            if not roots:
                roots = [connected[0]]

            layers: Dict[DraggableNodeItem, int] = {}
            q = deque()
            for r in roots:
                layers[r] = 0
                q.append(r)
            while q:
                u = q.popleft()
                for v in adj[u]:
                    if v not in layers:
                        layers[v] = layers[u] + 1
                        q.append(v)

            by_layer: Dict[int, List[DraggableNodeItem]] = {}
            for n, lyr in layers.items():
                by_layer.setdefault(lyr, []).append(n)

            # Barycenter ordering so children align near their callers (zero-tangle Mermaid flow)
            max_col_h = max(len(col) for col in by_layer.values()) * row_spacing
            y_index: Dict[DraggableNodeItem, float] = {}
            for lyr in sorted(by_layer.keys()):
                col_nodes = by_layer[lyr]
                if lyr > 0:
                    col_nodes.sort(
                        key=lambda n: (
                            sum(y_index.get(p, 0.0) for p in rev[n]) / max(1, len(rev[n]))
                            if rev[n] else 0.0
                        )
                    )
                col_h = len(col_nodes) * row_spacing
                start_y = 40.0 + max(0.0, (max_col_h - col_h) / 2.0)
                x_pos = 40.0 + lyr * col_spacing
                for idx, n in enumerate(col_nodes):
                    y_pos = start_y + idx * row_spacing
                    n.setPos(x_pos, y_pos)
                    y_index[n] = y_pos

            next_y_offset = 40.0 + max_col_h + 44.0

        if standalone:
            cols = min(4, max(1, len(standalone)))
            col_step = 244.0
            for idx, n in enumerate(standalone):
                c = idx % cols
                r = idx // cols
                n.setPos(40.0 + c * col_step, next_y_offset + r * row_spacing)

    def _layout_radial(self, nodes: List[DraggableNodeItem]) -> None:
        """Collision-free elliptical radial constellation."""
        node_set = set(nodes)
        roots = [n for n in nodes if n.node_type == "ENTRY"]
        connected = [n for n in nodes if n not in roots and any(e.source in node_set and e.target in node_set for e in n.edges)]
        others = [n for n in nodes if n not in roots and n not in connected]

        if not roots and connected:
            roots = [connected.pop(0)]
        elif not roots and others:
            roots = [others.pop(0)]

        for idx, n in enumerate(roots):
            n.setPos(-n._width / 2.0 + idx * 240.0, -n._height / 2.0)

        def place_ring(ring_nodes: List[DraggableNodeItem], rx: float, ry: float) -> None:
            if not ring_nodes:
                return
            for idx, n in enumerate(ring_nodes):
                ang = (2.0 * math.pi * idx) / len(ring_nodes)
                n.setPos(rx * math.cos(ang) - n._width / 2.0, ry * math.sin(ang) - n._height / 2.0)

        if connected:
            rx1 = max(340.0, len(connected) * 32.0)
            ry1 = max(240.0, len(connected) * 24.0)
            place_ring(connected, rx1, ry1)

        if others:
            rx2 = max(580.0 if connected else 340.0, len(others) * 30.0)
            ry2 = max(420.0 if connected else 250.0, len(others) * 22.0)
            place_ring(others, rx2, ry2)

        # Iterative overlap separation pass so no two boxes ever touch
        pad_x, pad_y = 24.0, 18.0
        for _ in range(18):
            moved = False
            for i in range(len(nodes)):
                for j in range(i + 1, len(nodes)):
                    a, b = nodes[i], nodes[j]
                    ax, ay = a.pos().x() + a._width / 2.0, a.pos().y() + a._height / 2.0
                    bx, by = b.pos().x() + b._width / 2.0, b.pos().y() + b._height / 2.0
                    ox = (a._width + b._width) / 2.0 + pad_x - abs(ax - bx)
                    oy = (a._height + b._height) / 2.0 + pad_y - abs(ay - by)
                    if ox > 0 and oy > 0:
                        moved = True
                        if ox < oy:
                            push = ox / 2.0
                            if ax <= bx:
                                a.setPos(a.pos().x() - push, a.pos().y())
                                b.setPos(b.pos().x() + push, b.pos().y())
                            else:
                                a.setPos(a.pos().x() + push, a.pos().y())
                                b.setPos(b.pos().x() - push, b.pos().y())
                        else:
                            push = oy / 2.0
                            if ay <= by:
                                a.setPos(a.pos().x(), a.pos().y() - push)
                                b.setPos(b.pos().x(), b.pos().y() + push)
                            else:
                                a.setPos(a.pos().x(), a.pos().y() + push)
                                b.setPos(b.pos().x(), b.pos().y() - push)
            if not moved:
                break

    def populate_graph(self, functions: List[Dict[str, Any]], imports: List[Dict[str, Any]]):
        """Builds a real call & dependency graph from discovered function instructions and imports."""
        self.scene.clear()
        self.all_nodes = []
        self.all_edges = []
        self._selected_node = None

        functions = functions or []
        imports = imports or []

        if not functions and not imports:
            self.kpi_nodes[1].setText("0")
            self.kpi_edges[1].setText("0")
            self.kpi_funcs[1].setText("0")
            self.kpi_apis[1].setText("0")
            self._clear_inspector()
            self.left_stack.setCurrentWidget(self.empty_state)
            return

        self.left_stack.setCurrentWidget(self.left_stack.widget(0))

        va_to_func_node: Dict[int, DraggableNodeItem] = {}
        rva_to_api_node: Dict[int, DraggableNodeItem] = {}

        # Scan all functions for real nodes and call targets
        active_funcs = functions[:30]
        for fn in active_funcs:
            name = fn.get("name", "func")
            va = fn.get("start_address", 0)
            is_entry = bool(fn.get("is_entry_point"))
            node_type = "ENTRY" if is_entry else "FUNCTION"
            sub = f"0x{va:08X}  ·  {len(fn.get('instructions', []))} insns"
            node = DraggableNodeItem(name, name, sub, node_type, fn, parent_widget=self)
            self.scene.addItem(node)
            self.all_nodes.append(node)
            if va:
                va_to_func_node[va] = node

        active_imports = imports[:24]
        for imp in active_imports:
            func_api = imp.get("function", "")
            lib = imp.get("library", "")
            sev = imp.get("severity", "Informational")
            rva = imp.get("rva", 0)
            node_type = "VULN" if sev in ("High", "Critical") else "API"
            sub = f"{lib}  ·  {sev}" if lib else sev
            node = DraggableNodeItem(func_api, func_api, sub, node_type, imp, parent_widget=self)
            self.scene.addItem(node)
            self.all_nodes.append(node)
            if rva:
                rva_to_api_node[rva] = node

        # Resolve REAL call & syscall edges across ALL functions (creating target nodes for external call VAs)
        seen_pairs: Set[Tuple[int, int]] = set()
        target_nodes_created = 0
        for fn in functions:
            src_node = va_to_func_node.get(fn.get("start_address", 0))
            if src_node is None:
                continue
            for insn in fn.get("instructions", []):
                ml = insn.get("mnemonic", "").lower()
                addr = insn.get("address", 0)

                if addr in rva_to_api_node:
                    dst_node = rva_to_api_node[addr]
                    pair = (id(src_node), id(dst_node))
                    if pair not in seen_pairs and dst_node is not src_node:
                        seen_pairs.add(pair)
                        kind = "vuln" if dst_node.node_type == "VULN" else "api"
                        edge = NodeEdgeItem(src_node, dst_node, edge_kind=kind, lane_idx=len(self.all_edges))
                        self.scene.addItem(edge)
                        self.all_edges.append(edge)

                if insn.get("is_call") or ml == "call":
                    m = _HEX_TARGET_RE.search(insn.get("op_str", ""))
                    if not m:
                        continue
                    try:
                        target_va = int(m.group(1), 16)
                    except ValueError:
                        continue
                    dst_node = va_to_func_node.get(target_va) or rva_to_api_node.get(target_va)
                    if dst_node is None and target_nodes_created < 16:
                        target_nodes_created += 1
                        t_name = f"sub_{target_va:08X}"
                        dst_node = DraggableNodeItem(
                            t_name,
                            t_name,
                            f"0x{target_va:08X}  ·  Call Target",
                            "TARGET",
                            {"name": t_name, "start_address": target_va},
                            parent_widget=self,
                        )
                        self.scene.addItem(dst_node)
                        self.all_nodes.append(dst_node)
                        va_to_func_node[target_va] = dst_node

                    if dst_node is not None and dst_node is not src_node:
                        pair = (id(src_node), id(dst_node))
                        if pair not in seen_pairs:
                            seen_pairs.add(pair)
                            kind = "vuln" if dst_node.node_type == "VULN" else ("api" if dst_node.node_type == "API" else "call")
                            edge = NodeEdgeItem(src_node, dst_node, edge_kind=kind, lane_idx=len(self.all_edges))
                            self.scene.addItem(edge)
                            self.all_edges.append(edge)

        self.kpi_nodes[1].setText(f"{len(self.all_nodes):,}")
        self.kpi_edges[1].setText(f"{len(self.all_edges):,}")
        self.kpi_funcs[1].setText(f"{len(va_to_func_node):,}")
        self.kpi_apis[1].setText(f"{len(active_imports):,}")

        self.auto_organize_layout()
        if self.all_nodes:
            self.on_node_clicked(self.all_nodes[0])

    def _clear_inspector(self) -> None:
        self.lbl_insp_name.setText("Click a node")
        for lv in self.insp_fields.values():
            lv.setText("—")
        self.txt_node_details.clear()
        self.btn_center.setEnabled(False)
        self.btn_copy_node.setEnabled(False)

    def on_node_clicked(self, node: DraggableNodeItem):
        if self._selected_node and self._selected_node is not node:
            self._selected_node.set_selected_visual(False)
        self._selected_node = node
        node.set_selected_visual(True)

        connected = set(node.edges)
        for edge in self.all_edges:
            edge.set_highlighted(edge in connected)

        callers = [e.source.label_text for e in node.edges if e.target is node]
        targets = [e.target.label_text for e in node.edges if e.source is node]

        type_labels = {
            "ENTRY": "Entry Point",
            "FUNCTION": "Subroutine",
            "TARGET": "Call Target",
            "API": "System API / Syscall",
            "VULN": "High-Risk API",
        }
        va = node.meta.get("start_address") or node.meta.get("rva") or 0
        self.lbl_insp_name.setText(node.label_text)
        self.insp_fields["type"].setText(type_labels.get(node.node_type, node.node_type))
        self.insp_fields["address"].setText(f"0x{va:08X}" if va else "—")
        self.insp_fields["in_deg"].setText(str(len(callers)))
        self.insp_fields["out_deg"].setText(str(len(targets)))

        lines = []
        if callers:
            lines.append("CALLED BY:")
            lines.extend(f"  <- {c}" for c in callers)
            lines.append("")
        if targets:
            lines.append("CALLS / TARGETS:")
            lines.extend(f"  -> {t}" for t in targets)
        if not callers and not targets:
            lines.append("No direct call edges resolved within the scanned range.")
            if node.meta.get("category"):
                lines.append(f"\nCategory: {node.meta.get('category')}")
            if node.meta.get("mitre"):
                lines.append(f"MITRE: {node.meta.get('mitre')}")

        self.txt_node_details.setPlainText("\n".join(lines))
        self.btn_center.setEnabled(True)
        self.btn_copy_node.setEnabled(True)

    def _center_selected_node(self) -> None:
        if self._selected_node:
            self.view.centerOn(self._selected_node)

    def _copy_selected_node(self) -> None:
        if self._selected_node:
            QApplication.clipboard().setText(self._selected_node.label_text)

    def _apply_filters(self):
        query = self.txt_filter.text().lower().strip()
        mode = self._filter_mode

        visible_nodes: Set[DraggableNodeItem] = set()
        for node in self.all_nodes:
            if mode == "Connected Only" and not node.edges:
                node.setVisible(False)
                continue
            if mode == "APIs & Syscalls" and node.node_type not in ("API", "VULN"):
                node.setVisible(False)
                continue

            if query and query not in node.label_text.lower() and query not in node.sublabel_text.lower():
                node.setVisible(False)
                continue

            node.setVisible(True)
            visible_nodes.add(node)

        for edge in self.all_edges:
            edge.setVisible(edge.source in visible_nodes and edge.target in visible_nodes)
        self.auto_organize_layout()
