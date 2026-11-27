"""
ReverseExe Animated Empty State Widget
Displayed cleanly whenever a table or search filter yields zero results.
Features a smooth QPainter pulse-ring + magnifier animation in the workstation palette.
"""

import math
from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel
from PySide6.QtGui import QPainter, QPen, QColor
from PySide6.QtCore import Qt, Signal, QTimer

from reversex.ui.components.pill_button import PillButton


class _AnimatedEmptyIcon(QWidget):
    """Subtle animated concentric pulse rings with a minimal search/shield glyph."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(76, 76)
        self._phase = 0.0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(45)

    def _tick(self) -> None:
        self._phase = (self._phase + 0.06) % (2 * math.pi)
        self.update()

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        cx = self.width() / 2.0
        cy = self.height() / 2.0

        # Subtle pulsing outer ring
        pulse = (math.sin(self._phase) + 1.0) * 0.5  # 0.0 .. 1.0
        outer_r = 24.0 + pulse * 8.0
        alpha = int(45 + (1.0 - pulse) * 75)
        painter.setPen(QPen(QColor(113, 90, 90, alpha), 1.8))
        painter.drawEllipse(int(cx - outer_r), int(cy - outer_r), int(outer_r * 2), int(outer_r * 2))

        # Inner static circle
        inner_r = 18.0
        painter.setPen(QPen(QColor("#565664"), 1.6))
        painter.drawEllipse(int(cx - inner_r), int(cy - inner_r), int(inner_r * 2), int(inner_r * 2))

        # Minimalist magnifier lens & handle
        painter.setPen(QPen(QColor("#D3DAD9"), 2.0, Qt.SolidLine, Qt.RoundCap))
        painter.drawEllipse(int(cx - 7), int(cy - 7), 12, 12)
        painter.drawLine(int(cx + 3), int(cy + 3), int(cx + 9), int(cy + 9))


class EmptyStateWidget(QWidget):
    action_clicked = Signal()

    def __init__(
        self,
        title: str = "No Results Found",
        subtitle: str = "No matching records were found for the current selection.",
        action_text: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self.setObjectName("EmptyStateCard")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet("""
            #EmptyStateCard {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #EmptyStateCard QLabel {
                border: none;
                background: transparent;
            }
        """)

        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignCenter)
        lay.setContentsMargins(32, 32, 32, 32)
        lay.setSpacing(10)

        self.icon = _AnimatedEmptyIcon(self)
        lay.addWidget(self.icon, alignment=Qt.AlignCenter)

        self.lbl_title = QLabel(title)
        self.lbl_title.setAlignment(Qt.AlignCenter)
        self.lbl_title.setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 600; border: none; background: transparent;")
        lay.addWidget(self.lbl_title)

        self.lbl_sub = QLabel(subtitle)
        self.lbl_sub.setWordWrap(True)
        self.lbl_sub.setMaximumWidth(520)
        self.lbl_sub.setAlignment(Qt.AlignCenter)
        self.lbl_sub.setStyleSheet("color: #9FA8A7; font-size: 12px; border: none; background: transparent;")
        lay.addWidget(self.lbl_sub)

        self.btn_action = PillButton(action_text or "Reset Filters", self, is_primary=False)
        self.btn_action.setFixedHeight(32)
        self.btn_action.setVisible(bool(action_text))
        self.btn_action.clicked.connect(self.action_clicked.emit)
        lay.addWidget(self.btn_action, alignment=Qt.AlignCenter)

    def set_message(self, title: str, subtitle: str, action_text: str = "") -> None:
        self.lbl_title.setText(title)
        self.lbl_sub.setText(subtitle)
        if action_text:
            self.btn_action.setText(action_text)
            self.btn_action.setVisible(True)
        else:
            self.btn_action.setVisible(False)
