"""
ReverseExe Static Analysis & Format Identification Dialog
Clean, minimal modal presenting detected binary format, architecture,
endianness, magic bytes, and entry point before opening the analysis workspace.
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

from reversex.formats.gate import FormatIdentificationResult


class FormatGateDialog(QDialog):
    def __init__(self, result: FormatIdentificationResult, filename: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle("ReverseExe — Static Analysis & Format Identification")
        self.setFixedWidth(540)
        self.setModal(True)

        self.setStyleSheet("""
            QDialog {
                background-color: #37353E;
                color: #D3DAD9;
            }
            #FormatGateCard {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            QLabel {
                background: transparent;
                border: none;
                color: #D3DAD9;
            }
            QPushButton {
                background-color: #44444E;
                color: #D3DAD9;
                border: 1px solid #565664;
                border-radius: 17px;
                padding: 6px 20px;
                font-size: 12px;
                font-weight: 500;
            }
            QPushButton:hover {
                background-color: #52525F;
                border-color: #D3DAD9;
                color: #FFFFFF;
            }
            #ProceedBtn {
                background-color: #715A5A;
                color: #FFFFFF;
                font-weight: 600;
                border: 1px solid #D3DAD9;
                border-radius: 17px;
                padding: 6px 24px;
            }
            #ProceedBtn:hover {
                background-color: #836969;
                border-color: #FFFFFF;
            }
            #ProceedBtn:pressed {
                background-color: #5A4747;
            }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(14)

        # 1. Clean Header (no decorative GATEWAY badge, no ReverseX text)
        lbl_title = QLabel("Static Analysis")
        lbl_title.setStyleSheet("font-size: 17px; font-weight: 700; color: #FFFFFF;")
        layout.addWidget(lbl_title)

        display_name = filename if len(filename) <= 56 else f"{filename[:26]}...{filename[-24:]}"
        lbl_file = QLabel(f"Target:  {display_name}")
        lbl_file.setToolTip(filename)
        lbl_file.setStyleSheet("color: #9FA8A7; font-size: 12px; font-family: Consolas;")
        layout.addWidget(lbl_file)

        # 2. Single Clean Metadata Card
        card = QFrame()
        card.setObjectName("FormatGateCard")
        c_layout = QGridLayout(card)
        c_layout.setContentsMargins(18, 16, 18, 16)
        c_layout.setHorizontalSpacing(24)
        c_layout.setVerticalSpacing(10)

        if isinstance(result.entry_point_hint, int):
            entry_hint = f"0x{result.entry_point_hint:X}"
        elif result.entry_point_hint:
            entry_hint = str(result.entry_point_hint)
        else:
            entry_hint = "—"

        metadata = [
            ("Format", str(result.display_name)),
            ("Container", f"{result.format_family} Executable"),
            ("Magic Bytes", str(result.magic_hex) if result.magic_hex else "—"),
            ("Target OS", str(result.os_target)),
            ("Architecture", str(result.architecture)),
            ("Endianness", str(result.endianness)),
            ("Entry Point", entry_hint),
        ]

        for row, (label_text, val_text) in enumerate(metadata):
            lbl_k = QLabel(label_text)
            lbl_k.setStyleSheet("color: #9FA8A7; font-size: 12px; font-weight: 500;")
            lbl_v = QLabel(val_text if val_text else "—")
            lbl_v.setStyleSheet("color: #FFFFFF; font-size: 12px; font-weight: 600; font-family: Consolas;")
            c_layout.addWidget(lbl_k, row, 0)
            c_layout.addWidget(lbl_v, row, 1)

        c_layout.setColumnStretch(0, 0)
        c_layout.setColumnStretch(1, 1)
        layout.addWidget(card)

        # 3. Clean Borderless Note
        lbl_reason = QLabel(result.reason)
        lbl_reason.setWordWrap(True)
        lbl_reason.setStyleSheet("color: #9FA8A7; font-size: 11px; line-height: 1.4;")
        layout.addWidget(lbl_reason)

        # 4. Action Buttons
        btn_layout = QHBoxLayout()
        btn_layout.setContentsMargins(0, 4, 0, 0)
        btn_layout.setSpacing(10)
        btn_layout.addStretch()

        btn_cancel = QPushButton("Cancel")
        btn_cancel.setFixedHeight(34)
        btn_cancel.setCursor(Qt.PointingHandCursor)
        btn_cancel.clicked.connect(self.reject)
        btn_layout.addWidget(btn_cancel)

        btn_proceed = QPushButton("Start Analysis")
        btn_proceed.setObjectName("ProceedBtn")
        btn_proceed.setFixedHeight(34)
        btn_proceed.setCursor(Qt.PointingHandCursor)
        btn_proceed.clicked.connect(self.accept)
        btn_proceed.setDefault(True)
        btn_layout.addWidget(btn_proceed)

        layout.addLayout(btn_layout)
        self.adjustSize()
