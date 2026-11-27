"""
ReverseX Visual Branding & Logo System
Provides high-DPI logo loading, procedural vector fallback,
and cohesive branding components across the workstation.
"""

import os
import sys
from typing import Optional
from PySide6.QtWidgets import QWidget, QHBoxLayout, QVBoxLayout, QLabel, QFrame
from PySide6.QtGui import QPixmap, QIcon, QPainter, QColor, QFont, QPen, QBrush
from PySide6.QtCore import Qt, QSize, QRect


_CACHED_PIXMAPS = {}


def get_logo_path() -> Optional[str]:
    """Resolves absolute path to ReverseX Logo.png (supports PyInstaller _MEIPASS)."""
    candidates = []
    if hasattr(sys, "_MEIPASS"):
        candidates.append(os.path.join(sys._MEIPASS, "ReverseX Logo.png"))
    candidates.extend([
        os.path.abspath("ReverseX Logo.png"),
        os.path.join(os.path.dirname(__file__), "..", "..", "..", "ReverseX Logo.png"),
        os.path.join(os.path.dirname(__file__), "..", "ReverseX Logo.png"),
    ])
    for c in candidates:
        if os.path.exists(c):
            return os.path.abspath(c)
    return None


def get_logo_pixmap(width: int = 64, height: Optional[int] = None) -> QPixmap:
    """
    Returns high-quality scaled logo pixmap with smooth transformation.
    Falls back to a procedural vector emblem if image file is not found.
    """
    if height is None:
        height = width

    cache_key = (width, height)
    if cache_key in _CACHED_PIXMAPS:
        return _CACHED_PIXMAPS[cache_key]

    path = get_logo_path()
    if path and os.path.exists(path):
        orig = QPixmap(path)
        if not orig.isNull():
            scaled = orig.scaled(
                width,
                height,
                Qt.KeepAspectRatio,
                Qt.SmoothTransformation,
            )
            _CACHED_PIXMAPS[cache_key] = scaled
            return scaled

    # Procedural Fallback Emblem: Stylized hexagonal ReverseX shield
    pixmap = QPixmap(width, height)
    pixmap.fill(Qt.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)

    # Outer Shield
    margin = max(2, int(width * 0.06))
    rect = QRect(margin, margin, width - 2 * margin, height - 2 * margin)
    painter.setBrush(QBrush(QColor("#715A5A")))
    painter.setPen(QPen(QColor("#D3DAD9"), max(1, int(width * 0.04))))
    painter.drawRoundedRect(rect, int(width * 0.22), int(height * 0.22))

    # Center Monogram "RXE"
    painter.setPen(QColor("#FFFFFF"))
    font_size = max(7, int(width * 0.32))
    painter.setFont(QFont("Segoe UI", font_size, QFont.Bold))
    painter.drawText(rect, Qt.AlignCenter, "RXE")

    painter.end()
    _CACHED_PIXMAPS[cache_key] = pixmap
    return pixmap


def get_app_icon() -> QIcon:
    """Returns application window icon."""
    path = get_logo_path()
    if path and os.path.exists(path):
        return QIcon(path)
    return QIcon(get_logo_pixmap(128))


class LogoBannerWidget(QWidget):
    """
    Top-bar branding banner displaying the ReverseX logo emblem
    and clean workstation title.
    """
    def __init__(self, parent=None, icon_size: int = 28):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.setAlignment(Qt.AlignVCenter)

        # Logo Emblem
        self.lbl_icon = QLabel()
        self.lbl_icon.setFixedSize(icon_size, icon_size)
        self.lbl_icon.setScaledContents(True)
        pix = get_logo_pixmap(icon_size * 2, icon_size * 2)
        self.lbl_icon.setPixmap(pix)
        self.lbl_icon.setStyleSheet("border: none; background: transparent;")
        layout.addWidget(self.lbl_icon)

        # Title
        self.lbl_title = QLabel("ReverseExe")
        self.lbl_title.setStyleSheet("""
            color: #D3DAD9;
            font-size: 15px;
            font-weight: 700;
            letter-spacing: 0.6px;
            border: none;
            background: transparent;
        """)
        layout.addWidget(self.lbl_title)


class HeroLogoWidget(QWidget):
    """
    Hero logo presentation for the Welcome / Command Center screen.
    Displays large high-res logo directly on the canvas with no enclosing box.
    """
    def __init__(self, parent=None, size: int = 110):
        super().__init__(parent)
        self.setFixedSize(size + 16, size + 16)
        self.setStyleSheet("background: transparent; border: none;")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setAlignment(Qt.AlignCenter)

        lbl = QLabel()
        lbl.setFixedSize(size, size)
        lbl.setScaledContents(True)
        lbl.setPixmap(get_logo_pixmap(size * 2, size * 2))
        lbl.setStyleSheet("border: none; background: transparent;")
        layout.addWidget(lbl)
