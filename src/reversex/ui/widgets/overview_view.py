"""
ReverseExe Overview & Rapid Triage Dashboard Widget (Tab 1)
Clean, breathable executive triage dashboard:
  - 4 Top KPI Metric Cards (Container, Size, Entropy, Structure)
  - Left Card: Binary Identity & Cryptographic Hashes (with per-row Copy)
  - Right Card: OS Security Mitigations & Hardening Posture
"""

import json
from typing import Dict, Any, List, Optional
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QFrame,
    QScrollArea,
    QApplication,
    QMessageBox,
)
from PySide6.QtCore import Qt

from reversex.ui.components.pill_button import PillButton


class KPICard(QFrame):
    """Sleek top metric summary card."""

    def __init__(self, label: str, parent=None):
        super().__init__(parent)
        self.setObjectName("KPICard")
        self.setStyleSheet("""
            #KPICard {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 10px;
            }
            #KPICard QLabel { border: none; background: transparent; }
        """)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        lay.setSpacing(4)

        self.lbl_title = QLabel(label)
        self.lbl_title.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        lay.addWidget(self.lbl_title)

        self.lbl_value = QLabel("—")
        self.lbl_value.setStyleSheet("color: #FFFFFF; font-size: 16px; font-weight: 700;")
        lay.addWidget(self.lbl_value)

        self.lbl_sub = QLabel("—")
        self.lbl_sub.setStyleSheet("color: #D3DAD9; font-size: 11px;")
        lay.addWidget(self.lbl_sub)

    def set_data(self, value: str, sub: str) -> None:
        self.lbl_value.setText(value)
        self.lbl_sub.setText(sub)


class OverviewViewWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 16)
        root.setSpacing(14)

        # 1. Clean Top Header Bar
        top_bar = QHBoxLayout()
        top_bar.setContentsMargins(0, 0, 0, 0)

        lbl_header = QLabel("Overview & Triage")
        lbl_header.setStyleSheet("font-size: 15px; font-weight: 700; color: #FFFFFF; border: none; background: transparent;")
        top_bar.addWidget(lbl_header)
        top_bar.addStretch()

        btn_export = PillButton("Export Hashes (JSON)", self, is_primary=False)
        btn_export.setFixedHeight(30)
        btn_export.clicked.connect(self._copy_all_hashes_json)
        top_bar.addWidget(btn_export)
        root.addLayout(top_bar)

        # 2. 4-Card KPI Summary Strip
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)

        self.kpi_container = KPICard("CONTAINER & ARCH", self)
        self.kpi_size = KPICard("FILE SIZE", self)
        self.kpi_entropy = KPICard("SHANNON ENTROPY", self)
        self.kpi_structure = KPICard("STRUCTURE", self)

        for card in (self.kpi_container, self.kpi_size, self.kpi_entropy, self.kpi_structure):
            kpi_row.addWidget(card, 1)
        root.addLayout(kpi_row)

        # 3. Scrollable Two-Column Detail Cards (never scroll horizontally)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        body = QWidget()
        body.setStyleSheet("background: transparent; border: none;")
        cols = QHBoxLayout(body)
        cols.setContentsMargins(0, 0, 0, 0)
        cols.setSpacing(14)
        cols.setAlignment(Qt.AlignTop)

        # --- LEFT CARD: Identity & Cryptographic Hashes ---
        left_card = QFrame()
        left_card.setObjectName("OverviewCard")
        left_card.setMinimumWidth(0)
        left_card.setStyleSheet("""
            #OverviewCard {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 12px;
            }
            #OverviewCard QLabel { border: none; background: transparent; }
        """)
        left_lay = QVBoxLayout(left_card)
        left_lay.setContentsMargins(20, 18, 20, 18)
        left_lay.setSpacing(12)

        lbl_id = QLabel("BINARY IDENTITY")
        lbl_id.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        left_lay.addWidget(lbl_id)

        self.id_grid = QGridLayout()
        self.id_grid.setHorizontalSpacing(18)
        self.id_grid.setVerticalSpacing(10)
        self.id_grid.setColumnStretch(0, 0)
        self.id_grid.setColumnStretch(1, 1)
        left_lay.addLayout(self.id_grid)

        sep = QFrame()
        sep.setFixedHeight(1)
        sep.setStyleSheet("background-color: #565664; border: none; margin: 4px 0px;")
        left_lay.addWidget(sep)

        lbl_hashes = QLabel("CRYPTOGRAPHIC HASHES")
        lbl_hashes.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        left_lay.addWidget(lbl_hashes)

        self.hashes_layout = QVBoxLayout()
        self.hashes_layout.setSpacing(8)
        left_lay.addLayout(self.hashes_layout)
        left_lay.addStretch()

        cols.addWidget(left_card, 1)

        # --- RIGHT CARD: Security Mitigations ---
        right_card = QFrame()
        right_card.setObjectName("OverviewCard")
        right_card.setMinimumWidth(0)
        right_card.setStyleSheet("""
            #OverviewCard {
                background-color: #44444E;
                border: 1px solid #565664;
                border-radius: 12px;
            }
            #OverviewCard QLabel { border: none; background: transparent; }
        """)
        right_lay = QVBoxLayout(right_card)
        right_lay.setContentsMargins(20, 18, 20, 18)
        right_lay.setSpacing(12)

        lbl_mit = QLabel("SECURITY MITIGATIONS & HARDENING")
        lbl_mit.setStyleSheet("color: #9FA8A7; font-size: 10px; font-weight: 700; letter-spacing: 0.8px;")
        right_lay.addWidget(lbl_mit)

        self.mitigations_layout = QVBoxLayout()
        self.mitigations_layout.setSpacing(10)
        right_lay.addLayout(self.mitigations_layout)
        right_lay.addStretch()

        cols.addWidget(right_card, 1)

        scroll.setWidget(body)
        root.addWidget(scroll, 1)

        self.current_profile: Dict[str, Any] = {}
        self.current_summary: Dict[str, Any] = {}

    def _clear_layout(self, lay) -> None:
        while lay.count():
            item = lay.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()
            elif item.layout():
                self._clear_layout(item.layout())

    def populate_overview(
        self,
        profile: Dict[str, Any],
        pe_summary: Optional[Dict[str, Any]] = None,
        sections: Optional[List[Dict[str, Any]]] = None,
        import_count: Optional[int] = None,
    ) -> None:
        self.current_profile = profile
        self.current_summary = pe_summary or {}

        size_bytes = profile.get("file_size", 0)
        size_mb = size_bytes / (1024 * 1024)
        size_short = f"{size_mb:.2f} MB" if size_mb >= 1.0 else f"{size_bytes / 1024:.1f} KB"

        entropy_val = profile.get("entropy", 0.0)
        entropy_sub = "Packed / Encrypted" if profile.get("is_packed") else "Normal Unpacked"

        format_str = profile.get("format", "Unknown")
        arch_str = (pe_summary.get("architecture") if pe_summary else None) or "x86_64"
        chars_list = pe_summary.get("characteristics", []) if pe_summary else []
        subsystem_str = ", ".join(chars_list) if chars_list else ((pe_summary.get("subsystem") if pe_summary else None) or "Standard Executable")
        ep_va = pe_summary.get("entry_point_va", 0) if pe_summary else 0
        img_base = pe_summary.get("image_base", 0) if pe_summary else 0
        ep_str = f"0x{ep_va:08X} (RVA 0x{pe_summary.get('entry_point_rva', 0):08X})" if pe_summary and "entry_point_rva" in pe_summary else f"0x{ep_va:08X}"
        base_str = f"0x{img_base:08X}" if img_base else "0x0 (PIE / Relocatable)"

        sec_count = pe_summary.get("number_of_sections") if pe_summary else None
        if sec_count is None and sections is not None:
            sec_count = len(sections)
        imp_count = import_count if import_count is not None else (pe_summary.get("import_count") if pe_summary else 0)

        # 1. Update KPI Cards
        self.kpi_container.set_data(format_str, arch_str)
        self.kpi_size.set_data(size_short, f"{size_bytes:,} bytes")
        self.kpi_entropy.set_data(f"{entropy_val:.4f} / 8.0", entropy_sub)
        self.kpi_structure.set_data(f"{sec_count or 0} Sections", f"{imp_count or 0} Dynamic APIs")

        # 2. Populate Binary Identity Grid
        self._clear_layout(self.id_grid)
        filename = profile.get("filename", "—")
        full_path = profile.get("file_path", "—")
        disp_name = filename if len(filename) <= 44 else f"{filename[:20]}...{filename[-18:]}"
        disp_path = full_path if len(full_path) <= 52 else f"{full_path[:24]}...{full_path[-24:]}"
        id_rows = [
            ("Filename", disp_name, filename),
            ("Location", disp_path, full_path),
            ("Type / Subsystem", subsystem_str, subsystem_str),
            ("Entry Point", ep_str, ep_str),
            ("Image Base", base_str, base_str),
        ]
        for r, (k, v, tip) in enumerate(id_rows):
            lbl_k = QLabel(k)
            lbl_k.setStyleSheet("color: #9FA8A7; font-size: 12px; font-weight: 500;")
            lbl_v = QLabel(str(v))
            lbl_v.setToolTip(str(tip))
            lbl_v.setWordWrap(True)
            lbl_v.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lbl_v.setStyleSheet("color: #FFFFFF; font-size: 12px; font-family: Consolas;")
            self.id_grid.addWidget(lbl_k, r, 0, Qt.AlignTop)
            self.id_grid.addWidget(lbl_v, r, 1)

        # 3. Populate Cryptographic Hashes with Inline Copy
        self._clear_layout(self.hashes_layout)
        hashes = profile.get("hashes", {})
        hash_rows = [
            ("MD5", hashes.get("md5", "—")),
            ("SHA-1", hashes.get("sha1", "—")),
            ("SHA-256", hashes.get("sha256", "—")),
            ("SHA-512", hashes.get("sha512", "—")),
            ("Imphash", pe_summary.get("imphash", "—") if pe_summary else "—"),
        ]
        for algo, val in hash_rows:
            row_w = QFrame()
            row_w.setStyleSheet("background-color: #37353E; border: 1px solid #565664; border-radius: 6px;")
            row_l = QHBoxLayout(row_w)
            row_l.setContentsMargins(10, 6, 8, 6)
            row_l.setSpacing(10)

            lbl_a = QLabel(algo)
            lbl_a.setFixedWidth(64)
            lbl_a.setStyleSheet("color: #9FA8A7; font-size: 11px; font-weight: 700; border: none; background: transparent;")
            row_l.addWidget(lbl_a)

            short_val = val if len(val) <= 36 else f"{val[:32]}..."
            lbl_v = QLabel(short_val)
            lbl_v.setToolTip(val)
            lbl_v.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lbl_v.setStyleSheet("color: #D3DAD9; font-size: 11px; font-family: Consolas; border: none; background: transparent;")
            row_l.addWidget(lbl_v, 1)

            btn_cp = QPushButton("Copy")
            btn_cp.setCursor(Qt.PointingHandCursor)
            btn_cp.setFixedSize(48, 22)
            btn_cp.setStyleSheet("""
                QPushButton { background-color: #44444E; color: #D3DAD9; border: 1px solid #565664; border-radius: 4px; font-size: 10px; padding: 0px; }
                QPushButton:hover { background-color: #715A5A; color: #FFFFFF; border-color: #D3DAD9; }
            """)
            btn_cp.clicked.connect(lambda checked=False, text=val, name=algo: self._copy_single_hash(name, text))
            row_l.addWidget(btn_cp)

            self.hashes_layout.addWidget(row_w)

        # 4. Populate Security Mitigations
        self._clear_layout(self.mitigations_layout)
        mitigations = (pe_summary.get("mitigations", {}) if pe_summary else {}) or {}
        has_overlay = pe_summary.get("has_overlay", False) if pe_summary else False
        overlay_size = pe_summary.get("overlay_size", 0) if pe_summary else 0
        is_elf = "ELF" in format_str.upper()

        mit_data = [
            (
                "ASLR / PIE",
                "Enabled" if mitigations.get("ASLR") else "Disabled",
                bool(mitigations.get("ASLR")),
                "Randomizes image base address in memory at load time." if mitigations.get("ASLR") else "Static load address; susceptible to fixed-address ROP.",
            ),
            (
                "DEP / NX Memory",
                "Enabled" if mitigations.get("DEP_NX") else "Disabled",
                bool(mitigations.get("DEP_NX")),
                "Non-executable stack and heap pages enforced." if mitigations.get("DEP_NX") else "Stack/heap execution permitted.",
            ),
        ]

        if is_elf:
            mit_data.extend([
                (
                    "Stack Canary",
                    "Enabled" if mitigations.get("Canary") else "Disabled",
                    bool(mitigations.get("Canary")),
                    "__stack_chk_fail protector detected." if mitigations.get("Canary") else "No stack canary symbol detected.",
                ),
                (
                    "GNU RELRO",
                    "Enabled" if mitigations.get("RELRO") else "Disabled",
                    bool(mitigations.get("RELRO")),
                    "GOT/PLT relocation entries protected from overwrite." if mitigations.get("RELRO") else "GOT entries may remain writable.",
                ),
            ])
        else:
            is_signed = pe_summary.get("is_signed", False) if pe_summary else False
            sig_size = pe_summary.get("signature_size", 0) if pe_summary else 0
            mit_data.extend([
                (
                    "Control Flow Guard",
                    "Enabled" if mitigations.get("CFG") else "Disabled",
                    bool(mitigations.get("CFG")),
                    "Validates indirect call targets via Guard CF bitmap." if mitigations.get("CFG") else "Indirect call targets unverified.",
                ),
                (
                    "SafeSEH",
                    "Enabled" if mitigations.get("SEH") else "Disabled",
                    bool(mitigations.get("SEH")),
                    "Structured exception handler table configured." if mitigations.get("SEH") else "No SafeSEH table or x64 unwind model.",
                ),
                (
                    "Authenticode Signature",
                    f"Signed ({sig_size:,} B)" if is_signed else "Unsigned",
                    is_signed,
                    f"PKCS#7 security directory present ({sig_size:,} bytes)." if is_signed else "No embedded digital signature directory.",
                ),
            ])

        mit_data.append((
            "Trailing Overlay",
            f"Detected ({overlay_size:,} B)" if has_overlay else "None",
            not has_overlay,
            f"Appended payload of {overlay_size:,} bytes beyond sections." if has_overlay else "File terminates cleanly at last section boundary.",
        ))

        for title, status, is_good, desc in mit_data:
            m_card = QFrame()
            m_card.setStyleSheet("background-color: #37353E; border: 1px solid #565664; border-radius: 8px;")
            m_lay = QVBoxLayout(m_card)
            m_lay.setContentsMargins(12, 10, 12, 10)
            m_lay.setSpacing(4)

            top_r = QHBoxLayout()
            top_r.setContentsMargins(0, 0, 0, 0)
            top_r.setAlignment(Qt.AlignVCenter)
            lbl_t = QLabel(title)
            lbl_t.setStyleSheet("color: #FFFFFF; font-size: 12px; font-weight: 600; border: none; background: transparent;")
            top_r.addWidget(lbl_t)
            top_r.addStretch()

            text_color = "#8FBC8F" if is_good else "#D08770"
            lbl_st = QLabel(status)
            lbl_st.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
            lbl_st.setStyleSheet(f"background: transparent; color: {text_color}; border: none; font-size: 11px; font-weight: 700;")
            top_r.addWidget(lbl_st)
            m_lay.addLayout(top_r)

            lbl_d = QLabel(desc)
            lbl_d.setWordWrap(True)
            lbl_d.setStyleSheet("color: #9FA8A7; font-size: 11px; border: none; background: transparent;")
            m_lay.addWidget(lbl_d)

            self.mitigations_layout.addWidget(m_card)

    def _copy_single_hash(self, algo: str, value: str) -> None:
        if not value or value == "—":
            return
        QApplication.clipboard().setText(value)
        QMessageBox.information(self, "Hash Copied", f"{algo} copied to clipboard:\n{value}")

    def _copy_all_hashes_json(self) -> None:
        if not self.current_profile:
            QMessageBox.information(self, "No Target Loaded", "Open a target binary first before exporting hashes.")
            return
        hashes = self.current_profile.get("hashes", {})
        data = {
            "filename": self.current_profile.get("filename", ""),
            "md5": hashes.get("md5", ""),
            "sha1": hashes.get("sha1", ""),
            "sha256": hashes.get("sha256", ""),
            "sha512": hashes.get("sha512", ""),
            "imphash": self.current_summary.get("imphash", ""),
        }
        QApplication.clipboard().setText(json.dumps(data, indent=2))
        QMessageBox.information(self, "Hashes Exported", "All binary cryptographic hashes copied as JSON.")
