"""
From Uiverse.io by mrhyddenn - https://uiverse.io/mrhyddenn/black-bullfrog-16
MIT License, Copyright (c) mrhyddenn

Adapted for ReverseX PySide6 Workstation:
12-blade radial fading spinner running with QTimer for smooth asynchronous operations
(AI routine reasoning, ANY.RUN detonation, binary parsing).
Matches palette: #37353E, #44444E, #715A5A, #D3DAD9.
"""

from PySide6.QtWidgets import QWidget
from PySide6.QtGui import QPainter, QColor, QPen, QBrush
from PySide6.QtCore import Qt, QTimer, QSize


class RadialBladeSpinner(QWidget):
    """
    12-blade radial loading spinner widget.
    Animates around 360 degrees with fading opacity across the 12 blades.
    """
    def __init__(self, parent=None, size: int = 24):
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.step = 0
        self.blade_count = 12
        self.base_color = QColor("#D3DAD9")
        self.accent_color = QColor("#715A5A")
        
        self.timer = QTimer(self)
        self.timer.setInterval(70)  # ~14 FPS smooth blade rotation
        self.timer.timeout.connect(self._on_tick)
        
        # Hide by default until started
        self.setVisible(False)

    def _on_tick(self):
        self.step = (self.step + 1) % self.blade_count
        self.update()

    def start(self):
        self.setVisible(True)
        if not self.timer.isActive():
            self.timer.start()

    def stop(self):
        self.timer.stop()
        self.setVisible(False)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        
        w = self.width()
        h = self.height()
        radius = min(w, h) / 2.0
        
        painter.translate(w / 2.0, h / 2.0)
        
        blade_w = max(1.5, radius * 0.16)
        blade_h = max(3.0, radius * 0.40)
        
        for i in range(self.blade_count):
            painter.save()
            angle = i * (360.0 / self.blade_count)
            painter.rotate(angle)
            
            # Opacity depends on distance from current step
            distance = (i - self.step) % self.blade_count
            alpha = int(255 * (1.0 - (distance / float(self.blade_count))))
            alpha = max(30, min(255, alpha))
            
            color = QColor(self.base_color)
            color.setAlpha(alpha)
            
            pen = QPen(color, blade_w, Qt.SolidLine, Qt.RoundCap)
            painter.setPen(pen)
            
            # Draw radial line extending outwards
            inner_r = radius * 0.45
            outer_r = radius * 0.85
            painter.drawLine(0, int(-inner_r), 0, int(-outer_r))
            
            painter.restore()
            
        painter.end()
