"""
From Uiverse.io by lucas_5777 - https://uiverse.io/lucas_5777/fluffy-chipmunk-60
MIT License, Copyright (c) kennyotsu-monochromia (kennyotsu monochromia), lucas_5777 (Lucas Crawford)

Adapted for ReverseX PySide6 Workstation:
Renders a 55px x 55px geometric engineering grid using strict palette:
- Base: #37353E
- Grid Accent: #44444E (subtle alpha #403E48)
"""

from PySide6.QtWidgets import QWidget
from PySide6.QtGui import QPainter, QColor, QPen
from PySide6.QtCore import Qt


class GridBackgroundWidget(QWidget):
    """
    Background container widget that renders a subtle, minimalist 55px x 55px grid.
    Can be used as a container or as a standalone canvas background.
    """
    def __init__(self, parent=None, grid_size: int = 55):
        super().__init__(parent)
        self.grid_size = grid_size
        self.bg_color = QColor("#37353E")
        self.grid_color = QColor(68, 68, 78, 90)  # #44444E with subtle transparency

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, False)
        
        # Fill base dark slate background (#37353E)
        painter.fillRect(self.rect(), self.bg_color)
        
        # Draw subtle grid lines
        pen = QPen(self.grid_color, 1)
        painter.setPen(pen)
        
        w = self.width()
        h = self.height()
        
        # Vertical grid lines
        x = 0
        while x < w:
            painter.drawLine(x, 0, x, h)
            x += self.grid_size
            
        # Horizontal grid lines
        y = 0
        while y < h:
            painter.drawLine(0, y, w, y)
            y += self.grid_size
            
        painter.end()
