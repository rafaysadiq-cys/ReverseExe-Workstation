"""
ReverseExe Start / Welcome View
Clean, full-canvas Start screen:
  - Floating borderless Hero Logo + ReverseExe Header
  - Full-area clickable Drop Zone with subtle animated binary-drop indicator
  - Compact, adaptive Recent Files panel (no fake data, no awkward empty void)
"""

import os
import math
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QListWidget,
    QListWidgetItem,
    QFrame,
    QSizePolicy,
)
from PySide6.QtGui import QPainter, QPen, QColor
from PySide6.QtCore import Qt, Signal, QTimer

from reversex.ui.components.grid_background import GridBackgroundWidget
from reversex.ui.components.pill_button import PillButton
from reversex.ui.branding import HeroLogoWidget
from reversex.core.database.history import AnalysisHistoryStore


class AnimatedDropIcon(QWidget):
    """Minimalist animated binary-drop tray & floating arrow icon."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(48, 48)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self._phase = 0.0
        self._hovered = False

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(40)

    def set_hovered(self, hovered: bool) -> None:
        self._hovered = hovered
        self.update()

    def _tick(self) -> None:
        self._phase = (self._phase + 0.1) % (2 * math.pi)
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        accent = QColor("#D3DAD9") if self._hovered else QColor("#9FA8A7")
        tray_color = QColor("#D3DAD9") if self._hovered else QColor("#715A5A")

        # Gentle vertical float on the arrow
        offset_y = math.sin(self._phase) * 2.5

        pen_arrow = QPen(accent, 2.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        painter.setPen(pen_arrow)

        cx = self.width() / 2.0
        top_y = 8.0 + offset_y
        bot_y = 26.0 + offset_y

        # Vertical stem
        painter.drawLine(int(cx), int(top_y), int(cx), int(bot_y))
        # Arrow head
        painter.drawLine(int(cx - 7), int(bot_y - 7), int(cx), int(bot_y))
        painter.drawLine(int(cx + 7), int(bot_y - 7), int(cx), int(bot_y))

        # Tray bracket at bottom
        pen_tray = QPen(tray_color, 2.2, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
        painter.setPen(pen_tray)
        painter.drawLine(10, 30, 10, 38)
        painter.drawLine(10, 38, 38, 38)
        painter.drawLine(38, 38, 38, 30)


class ClickableDropPanel(QFrame):
    """Full-area clickable drop zone that opens the file picker on any left-click."""
    clicked = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("DropPanel")
        self.setCursor(Qt.PointingHandCursor)
        self.drop_icon: AnimatedDropIcon = None

    def enterEvent(self, event):
        if self.drop_icon:
            self.drop_icon.set_hovered(True)
        super().enterEvent(event)

    def leaveEvent(self, event):
        if self.drop_icon:
            self.drop_icon.set_hovered(False)
        super().leaveEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


class WelcomeViewWidget(GridBackgroundWidget):
    open_requested = Signal()
    feature_clicked = Signal(int)
    recent_file_selected = Signal(str)

    def __init__(self, parent=None, history_store: AnalysisHistoryStore = None):
        super().__init__(parent, grid_size=55)
        self.history_store = history_store or AnalysisHistoryStore()

        outer = QVBoxLayout(self)
        outer.setAlignment(Qt.AlignTop)
        outer.setContentsMargins(48, 28, 48, 28)

        wrapper = QWidget()
        wrapper.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        wrapper.setStyleSheet("background: transparent; border: none;")
        w_layout = QVBoxLayout(wrapper)
        w_layout.setContentsMargins(0, 0, 0, 0)
        w_layout.setSpacing(16)

        # 1. Top Brand Header (Floating borderless logo + Title)
        header_row = QHBoxLayout()
        header_row.setContentsMargins(4, 0, 4, 0)
        header_row.setSpacing(14)
        header_row.setAlignment(Qt.AlignVCenter | Qt.AlignLeft)

        hero_logo = HeroLogoWidget(self, size=68)
        header_row.addWidget(hero_logo, 0, Qt.AlignVCenter)

        title_col = QVBoxLayout()
        title_col.setContentsMargins(0, 0, 0, 0)
        title_col.setSpacing(2)
        title_col.setAlignment(Qt.AlignVCenter)
        lbl_title = QLabel("ReverseExe")
        lbl_title.setStyleSheet("color: #FFFFFF; font-size: 30px; font-weight: 700; letter-spacing: 0.5px; border: none; background: transparent;")
        title_col.addWidget(lbl_title)

        lbl_sub = QLabel("Static & Behavioral Binary Analysis Workbench")
        lbl_sub.setStyleSheet("color: #9FA8A7; font-size: 13px; border: none; background: transparent;")
        title_col.addWidget(lbl_sub)

        header_row.addLayout(title_col)
        header_row.addStretch()
        w_layout.addLayout(header_row)

        divider = QFrame()
        divider.setFixedHeight(1)
        divider.setStyleSheet("background-color: #4E4E5A; border: none;")
        w_layout.addWidget(divider)

        # 2. Wide, Full-Area Clickable Drag & Drop / Open Binary Box
        drop_panel = ClickableDropPanel(self)
        drop_panel.setMinimumHeight(280)
        drop_panel.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        drop_panel.clicked.connect(self.open_requested.emit)
        drop_panel.setStyleSheet("""
            #DropPanel {
                background-color: rgba(68, 68, 78, 180);
                border: 1.5px dashed #715A5A;
                border-radius: 16px;
            }
            #DropPanel:hover {
                background-color: rgba(78, 78, 90, 200);
                border: 1.5px dashed #D3DAD9;
            }
            #DropPanel QLabel {
                border: none;
                background: transparent;
            }
        """)
        dp_layout = QVBoxLayout(drop_panel)
        dp_layout.setContentsMargins(48, 36, 48, 36)
        dp_layout.setSpacing(10)
        dp_layout.setAlignment(Qt.AlignCenter)

        drop_icon = AnimatedDropIcon(drop_panel)
        drop_panel.drop_icon = drop_icon
        dp_layout.addWidget(drop_icon, alignment=Qt.AlignCenter)

        lbl_drop_title = QLabel("Drop Target Executable Here")
        lbl_drop_title.setStyleSheet("color: #FFFFFF; font-size: 19px; font-weight: 600;")
        lbl_drop_title.setAlignment(Qt.AlignCenter)
        dp_layout.addWidget(lbl_drop_title)

        lbl_drop_sub = QLabel("Supports Windows PE (.exe, .dll, .sys) and Linux ELF (.elf, .so) binaries")
        lbl_drop_sub.setStyleSheet("color: #9FA8A7; font-size: 13px;")
        lbl_drop_sub.setAlignment(Qt.AlignCenter)
        dp_layout.addWidget(lbl_drop_sub)

        dp_layout.addSpacing(8)

        btn_open = PillButton("Open Target Binary  (Ctrl+O)", self, is_primary=True)
        btn_open.setFixedHeight(44)
        btn_open.setFixedWidth(290)
        btn_open.clicked.connect(self.open_requested.emit)
        dp_layout.addWidget(btn_open, alignment=Qt.AlignCenter)

        w_layout.addWidget(drop_panel, 4)

        # 3. Adaptive Recent Files Panel (compact when empty, expands when populated)
        self.recent_panel = QFrame()
        self.recent_panel.setObjectName("RecentPanel")
        self.recent_panel.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        self.recent_panel.setStyleSheet("""
            #RecentPanel {
                background-color: rgba(68, 68, 78, 175);
                border: 1px solid #565664;
                border-radius: 12px;
            }
            #RecentPanel QLabel {
                border: none;
                background: transparent;
            }
        """)
        rp_layout = QVBoxLayout(self.recent_panel)
        rp_layout.setContentsMargins(20, 12, 20, 12)
        rp_layout.setSpacing(6)
        rp_layout.setAlignment(Qt.AlignTop)

        rp_header = QHBoxLayout()
        rp_header.setContentsMargins(0, 0, 0, 0)
        lbl_recent = QLabel("RECENT")
        lbl_recent.setStyleSheet("color: #9FA8A7; font-size: 11px; font-weight: 700; letter-spacing: 0.8px;")
        rp_header.addWidget(lbl_recent)
        rp_header.addStretch()

        self.btn_clear_recent = QPushButton("Clear")
        self.btn_clear_recent.setCursor(Qt.PointingHandCursor)
        self.btn_clear_recent.setStyleSheet("QPushButton { color: #9FA8A7; background: transparent; border: none; font-size: 12px; padding: 0px 4px; } QPushButton:hover { color: #FFFFFF; }")
        self.btn_clear_recent.clicked.connect(self._clear_recent)
        rp_header.addWidget(self.btn_clear_recent)
        rp_layout.addLayout(rp_header)

        self.list_recent = QListWidget()
        self.list_recent.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.list_recent.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.list_recent.setTextElideMode(Qt.ElideMiddle)
        self.list_recent.setStyleSheet("""
            QListWidget {
                background: transparent;
                border: none;
                outline: 0;
                color: #D3DAD9;
                font-size: 13px;
                padding: 0px;
            }
            QListWidget::item {
                padding: 7px 10px;
                border-radius: 6px;
            }
            QListWidget::item:hover {
                background-color: #4E4E5A;
                color: #FFFFFF;
            }
        """)
        self.list_recent.itemClicked.connect(self._on_recent_clicked)
        rp_layout.addWidget(self.list_recent)

        w_layout.addWidget(self.recent_panel, 0)

        outer.addWidget(wrapper, 1)
        self.refresh_recent_files()

    def refresh_recent_files(self) -> None:
        self.list_recent.clear()
        recent = self.history_store.get_recent(limit=6)
        if not recent:
            self.btn_clear_recent.setVisible(False)
            item = QListWidgetItem("No recent files — opened binaries will appear here for quick access.")
            item.setFlags(Qt.NoItemFlags)
            item.setTextAlignment(Qt.AlignCenter)
            self.list_recent.addItem(item)
            self.list_recent.setFixedHeight(42)
            return

        self.btn_clear_recent.setVisible(True)
        for rec in recent:
            name = rec["filename"]
            fmt = rec.get("format_name") or "Binary"
            ts = rec.get("analyzed_at") or ""
            sha = (rec.get("sha256") or "")[:12]
            text = f"{name}   •   {fmt}   •   SHA256: {sha}...   •   {ts}"
            item = QListWidgetItem(text)
            item.setToolTip(rec["file_path"])
            item.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            item.setData(Qt.UserRole, rec["file_path"])
            self.list_recent.addItem(item)

        row_height = 35
        self.list_recent.setFixedHeight(min(185, max(42, len(recent) * row_height + 6)))

    def _clear_recent(self) -> None:
        self.history_store.clear_history()
        self.refresh_recent_files()

    def _on_recent_clicked(self, item: QListWidgetItem) -> None:
        path = item.data(Qt.UserRole)
        if path and os.path.exists(path):
            self.recent_file_selected.emit(path)
