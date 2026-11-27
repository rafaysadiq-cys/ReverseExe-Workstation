"""
From Uiverse.io by 3bdel3ziz-T - https://uiverse.io/3bdel3ziz-T/angry-grasshopper-50
MIT License, Copyright (c) 3bdel3ziz-T (3bdel3zizT)

Adapted for ReverseX PySide6 Workstation:
Minimalist animated hamburger / sidebar toggle button that animates between
3 horizontal lines (expanded sidebar) and cross 'X' / arrow indicator (collapsed sidebar).
Matches palette: #37353E, #44444E, #715A5A, #D3DAD9.
"""

from PySide6.QtWidgets import QPushButton
from PySide6.QtGui import QPainter, QColor, QPen, QBrush
from PySide6.QtCore import Qt, QSize, QPropertyAnimation, Property


class BurgerToggle(QPushButton):
    """
    Collapsible sidebar hamburger button.
    When checked (sidebar collapsed), animates into a distinct crossed state.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setFixedSize(36, 36)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Toggle Collapsible Sidebar")
        
        self.line_color = QColor("#D3DAD9")
        self.bg_hover = QColor("#44444E")
        self.bg_active = QColor("#715A5A")
        self.is_hovered = False

    def enterEvent(self, event):
        self.is_hovered = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self.is_hovered = False
        self.update()
        super().leaveEvent(event)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        
        rect = self.rect()
        
        # Hover / Active pill background
        if self.isChecked():
            painter.setBrush(QBrush(self.bg_active))
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(rect.adjusted(2, 2, -2, -2), 8, 8)
        elif self.is_hovered:
            painter.setBrush(QBrush(self.bg_hover))
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(rect.adjusted(2, 2, -2, -2), 8, 8)
            
        cx = rect.center().x()
        cy = rect.center().y()
        
        pen = QPen(self.line_color, 2, Qt.SolidLine, Qt.RoundCap)
        painter.setPen(pen)
        
        if self.isChecked():
            # Draw 'X' lines when collapsed
            d = 7
            painter.drawLine(cx - d, cy - d, cx + d, cy + d)
            painter.drawLine(cx - d, cy + d, cx + d, cy - d)
        else:
            # Draw 3 minimalist horizontal bars
            bar_w = 9
            painter.drawLine(cx - bar_w, cy - 6, cx + bar_w, cy - 6)
            painter.drawLine(cx - bar_w, cy,     cx + bar_w, cy)
            painter.drawLine(cx - bar_w, cy + 6, cx + bar_w, cy + 6)
            
        painter.end()
