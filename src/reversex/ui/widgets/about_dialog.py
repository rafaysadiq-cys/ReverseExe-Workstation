"""
Modern About Dialog for ReverseExe Workstation.
Clean, plain-English presentation aligned with ReverseExe's 4-color palette
(#37353E, #44444E, #715A5A, #D3DAD9).
"""

from PySide6.QtWidgets import (
    QDialog,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QFrame,
    QGridLayout,
)
from PySide6.QtCore import Qt

from reversex.ui.branding import get_logo_pixmap, get_app_icon


class AboutReverseExeDialog(QDialog):
    """Dark-themed About ReverseExe dialog written for a general audience."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("About ReverseExe")
        self.setWindowIcon(get_app_icon())
        self.setFixedWidth(610)
        self.setModal(True)
        self.setStyleSheet("""
            QDialog {
                background-color: #37353E;
                color: #D3DAD9;
                border: 1px solid #5A5763;
            }
            QFrame#AboutCard {
                background-color: #44444E;
                border: 1px solid #575560;
                border-radius: 10px;
            }
            QLabel {
                background: transparent;
                border: none;
                color: #D3DAD9;
            }
            QLabel#SectionTitle {
                color: #FFFFFF;
                font-size: 13px;
                font-weight: 700;
            }
            QLabel#Muted {
                color: #B4BCBB;
                font-size: 12px;
            }
            QPushButton#CloseBtn {
                background-color: #715A5A;
                color: #FFFFFF;
                border: 1px solid #8A6F6F;
                border-radius: 8px;
                padding: 7px 22px;
                font-size: 12px;
                font-weight: 600;
            }
            QPushButton#CloseBtn:hover {
                background-color: #826767;
            }
        """)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 22, 24, 20)
        root.setSpacing(14)

        # Header Row
        hdr = QHBoxLayout()
        hdr.setSpacing(16)

        logo_lbl = QLabel()
        logo_lbl.setPixmap(get_logo_pixmap(56, 56))
        logo_lbl.setFixedSize(60, 60)
        logo_lbl.setAlignment(Qt.AlignCenter)
        hdr.addWidget(logo_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_col.setAlignment(Qt.AlignVCenter)

        app_title = QLabel("ReverseExe")
        app_title.setStyleSheet("font-size: 22px; font-weight: 700; color: #FFFFFF;")
        title_col.addWidget(app_title)

        subtitle = QLabel("Offline Binary Inspection & Safe Execution Workstation")
        subtitle.setStyleSheet("font-size: 13px; color: #D3DAD9; font-weight: 500;")
        title_col.addWidget(subtitle)

        version_lbl = QLabel("Version 1.0.0  •  Windows x64")
        version_lbl.setStyleSheet("font-size: 11px; color: #9FA8A7;")
        title_col.addWidget(version_lbl)

        hdr.addLayout(title_col, 1)
        root.addLayout(hdr)

        # Card 1: What ReverseExe Does
        card1 = QFrame()
        card1.setObjectName("AboutCard")
        c1_lay = QVBoxLayout(card1)
        c1_lay.setContentsMargins(16, 14, 16, 14)
        c1_lay.setSpacing(6)

        c1_title = QLabel("What ReverseExe Does")
        c1_title.setObjectName("SectionTitle")
        c1_lay.addWidget(c1_title)

        c1_body = QLabel(
            "ReverseExe lets you open Windows (.exe, .dll) and Linux (.elf, .so) programs directly on your "
            "computer to see how they work inside. You can check file fingerprints, view readable strings and "
            "code structure, inspect control-flow graphs, test programs inside an isolated sandbox, and export "
            "clear security reports—all in one place."
        )
        c1_body.setObjectName("Muted")
        c1_body.setWordWrap(True)
        c1_lay.addWidget(c1_body)
        root.addWidget(card1)

        # Card 2: Key Highlights
        card2 = QFrame()
        card2.setObjectName("AboutCard")
        c2_lay = QVBoxLayout(card2)
        c2_lay.setContentsMargins(16, 14, 16, 14)
        c2_lay.setSpacing(10)

        c2_title = QLabel("Key Highlights")
        c2_title.setObjectName("SectionTitle")
        c2_lay.addWidget(c2_title)

        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(10)
        highlights = [
            ("Private & Offline", "All analysis runs locally on your PC. Nothing is uploaded to the internet."),
            ("Clear Visual Views", "Explore functions, flow graphs, C-style code, and text in clean tabs."),
            ("Isolated Sandbox", "Test unknown files safely in a contained environment without risking your OS."),
            ("Safe Byte Editing", "Inspect and patch bytes safely—your original file is never overwritten."),
        ]
        for idx, (head, desc) in enumerate(highlights):
            row = idx // 2
            col = idx % 2
            cell = QVBoxLayout()
            cell.setSpacing(2)
            hl = QLabel(head)
            hl.setStyleSheet("font-size: 12px; font-weight: 700; color: #FFFFFF;")
            dl = QLabel(desc)
            dl.setObjectName("Muted")
            dl.setWordWrap(True)
            cell.addWidget(hl)
            cell.addWidget(dl)
            grid.addLayout(cell, row, col)
        c2_lay.addLayout(grid)
        root.addWidget(card2)

        # Footer Row
        ftr = QHBoxLayout()
        ftr.addStretch()
        close_btn = QPushButton("Close")
        close_btn.setObjectName("CloseBtn")
        close_btn.setCursor(Qt.PointingHandCursor)
        close_btn.clicked.connect(self.accept)
        ftr.addWidget(close_btn)
        root.addLayout(ftr)
