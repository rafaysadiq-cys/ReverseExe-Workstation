"""
Interactive User Guide Tab for ReverseExe Workstation.
Explains every tab in short, plain language with Step 1, Step 2, Step 3 actions
and clear expected results for a general audience.
"""

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QFrame,
    QPushButton,
    QLineEdit,
)
from PySide6.QtCore import Qt, Signal


_TAB_GUIDES = [
    (
        0,
        "Welcome / Start",
        "Entry point to load a program safely.",
        [
            "Step 1: Drag and drop an .exe, .dll, or .elf file (or click Open Target Binary).",
            "Step 2: Review the file format details in the pop-up check.",
            "Step 3: Click Start Analysis to open the workspace.",
        ],
        "Result: Loads your file read-only and unlocks all analysis tabs.",
    ),
    (
        1,
        "Overview & Triage (F1)",
        "Quick summary of file identity, packing, and security flags.",
        [
            "Step 1: Check Entropy and File Size at the top.",
            "Step 2: Copy MD5 or SHA-256 hashes if you need to verify the file.",
            "Step 3: Review Security Mitigations (ASLR, DEP, Signature) on the right.",
        ],
        "Result: Tells you immediately if the file is signed, packed, or missing protections.",
    ),
    (
        2,
        "Section Headers (F12)",
        "Shows how the program divides its memory into sections.",
        [
            "Step 1: Scan the memory bar and section table (.text, .rsrc, etc.).",
            "Step 2: Look for W^X alerts (sections that are both Writable and Executable).",
            "Step 3: Click any row to inspect its exact address and entropy.",
        ],
        "Result: Helps spot hidden or self-modifying code regions.",
    ),
    (
        3,
        "Imports & Dynamic APIs (F11)",
        "Lists system functions the program asks the OS to run.",
        [
            "Step 1: Browse the table of imported DLLs or Linux syscalls.",
            "Step 2: Use the search box to find network, file, or memory APIs.",
            "Step 3: Click an API row to read what it does on the right.",
        ],
        "Result: Reveals what actions the program is capable of performing.",
    ),
    (
        4,
        "Strings Listing (F9)",
        "Finds readable text, links, IPs, and commands inside the file.",
        [
            "Step 1: Switch between All Strings and Security Indicators.",
            "Step 2: Type keywords (like http, .exe, or registry) in the search bar.",
            "Step 3: Click a string to view its exact file offset and full text.",
        ],
        "Result: Surfaces hidden URLs, server addresses, error messages, and file paths.",
    ),
    (
        5,
        "Functions & Symbols (F8)",
        "Lists all discovered code functions inside the binary.",
        [
            "Step 1: Browse the function list (such as entry_point) and instruction counts.",
            "Step 2: Filter by function name or address.",
            "Step 3: Select a function to jump to its code and graphs.",
        ],
        "Result: Gives you a clean map of every routine in the program.",
    ),
    (
        6,
        "Disassembly Listing (F2)",
        "Shows the raw machine instructions step by step.",
        [
            "Step 1: Scroll through the decoded x86/x64 instructions.",
            "Step 2: Enter a hex address or opcode in the filter bar to jump directly.",
            "Step 3: Click any instruction to inspect its operands on the right.",
        ],
        "Result: Lets you read the exact low-level steps the CPU executes.",
    ),
    (
        7,
        "Control Flow Graph (Space)",
        "Turns assembly instructions into a visual flowchart of blocks.",
        [
            "Step 1: View how code branches into True, False, and Jump paths.",
            "Step 2: Drag or zoom the canvas to follow loops and conditions.",
            "Step 3: Click any block to read its instructions in the side panel.",
        ],
        "Result: Makes complex decision logic easy to follow at a glance.",
    ),
    (
        8,
        "Interactive Call Graph (F4)",
        "Visualizes which functions call which system APIs.",
        [
            "Step 1: Switch between Tree Layout and Radial Network at the top.",
            "Step 2: Drag nodes or zoom in to inspect dense API connections.",
            "Step 3: Follow lines from a function to its called APIs.",
        ],
        "Result: Shows the program's overall behavior map in one diagram.",
    ),
    (
        9,
        "C Pseudocode (F5)",
        "Converts assembly instructions into readable C-style code.",
        [
            "Step 1: Read the reconstructed C logic with line numbers.",
            "Step 2: Toggle Clean Logic to hide filler padding instructions.",
            "Step 3: Click any label in Calls & Labels to jump straight to it.",
        ],
        "Result: Helps you understand program logic without reading raw assembly.",
    ),
    (
        10,
        "Hex Viewer & Patcher (F3)",
        "Inspects raw file bytes and lets you test safe byte edits.",
        [
            "Step 1: Click any byte or use arrow keys to view live number values on the right.",
            "Step 2: Use NOP Fill, Invert Jump, or Custom Patch to stage an edit.",
            "Step 3: Click Export Patched Binary to save a separate modified copy.",
        ],
        "Result: Safely creates a patched copy while keeping your original file untouched.",
    ),
    (
        11,
        "Behavior Analysis (F10)",
        "Summarizes risky behaviors mapped to MITRE ATT&CK.",
        [
            "Step 1: Review Critical and Medium findings in the main table.",
            "Step 2: Filter by severity or search by MITRE ID.",
            "Step 3: Click a finding to read its evidence and Truth Matrix status.",
        ],
        "Result: Highlights suspicious traits backed by real structural evidence.",
    ),
    (
        12,
        "Vulnerability Audit (F6)",
        "Checks functions against known CWE security weaknesses.",
        [
            "Step 1: Select a routine from the dropdown or click Scan All Routines.",
            "Step 2: Check the CVSS score, CWE category, and suggested function name.",
            "Step 3: Read the audit summary and remediation notes on the right.",
        ],
        "Result: Identifies potential memory or logic risks offline.",
    ),
    (
        13,
        "Dynamic Sandbox (F7)",
        "Runs or emulates the file safely without harming your PC.",
        [
            "Step 1: Click Run in Sandbox (isolated) or Emulate Trace (in-memory CPU).",
            "Step 2: Check Process Output and Event Timeline for runtime actions.",
            "Step 3: Open Register Trace and Threat Telemetry to inspect CPU steps and indicators.",
        ],
        "Result: Shows live behavior and telemetry while protecting your Windows system.",
    ),
    (
        14,
        "Executive Audit Report",
        "Combines all findings into a shareable security report.",
        [
            "Step 1: Review the Threat Verdict and Risk Score in Overview.",
            "Step 2: Switch between APIs & Sections, Findings, and Markdown tabs.",
            "Step 3: Click Export HTML, Export .md, or Export JSON to save the report.",
        ],
        "Result: Produces a clean, standalone report ready to share or archive.",
    ),
]


class GuideViewWidget(QWidget):
    """Clean, searchable step-by-step guide covering every ReverseExe tab."""

    tab_requested = Signal(int)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._cards = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(14)

        # Header + Search
        hdr = QHBoxLayout()
        hdr.setSpacing(12)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("Workstation Guide")
        title.setStyleSheet("font-size: 18px; font-weight: 700; color: #FFFFFF;")
        sub = QLabel("Short, step-by-step instructions for every tab in ReverseExe.")
        sub.setStyleSheet("font-size: 12px; color: #9FA8A7;")
        title_col.addWidget(title)
        title_col.addWidget(sub)
        hdr.addLayout(title_col, 1)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Filter tabs or keywords (e.g. sandbox, hex, graph)...")
        self.search_box.setFixedWidth(320)
        self.search_box.setStyleSheet("""
            QLineEdit {
                background-color: #44444E;
                color: #D3DAD9;
                border: 1px solid #5A5763;
                border-radius: 16px;
                padding: 7px 14px;
                font-size: 12px;
            }
            QLineEdit:focus {
                border: 1px solid #715A5A;
            }
        """)
        self.search_box.textChanged.connect(self._filter_cards)
        hdr.addWidget(self.search_box)
        root.addLayout(hdr)

        # Scrollable Cards Container
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        container = QWidget()
        container.setStyleSheet("background: transparent;")
        self.cards_layout = QVBoxLayout(container)
        self.cards_layout.setContentsMargins(0, 0, 6, 0)
        self.cards_layout.setSpacing(12)

        for tab_idx, name, summary, steps, result in _TAB_GUIDES:
            card = self._create_tab_card(tab_idx, name, summary, steps, result)
            self._cards.append((card, f"{name} {summary} {' '.join(steps)} {result}".lower()))
            self.cards_layout.addWidget(card)

        self.cards_layout.addStretch()
        scroll.setWidget(container)
        root.addWidget(scroll, 1)

    def _create_tab_card(self, tab_idx: int, name: str, summary: str, steps: list, result: str) -> QFrame:
        card = QFrame()
        card.setStyleSheet("""
            QFrame#GuideCard {
                background-color: #44444E;
                border: 1px solid #575560;
                border-radius: 10px;
            }
        """)
        card.setObjectName("GuideCard")

        lay = QVBoxLayout(card)
        lay.setContentsMargins(18, 14, 18, 14)
        lay.setSpacing(6)

        # Card Header Row
        top = QHBoxLayout()
        top.setSpacing(10)

        num_lbl = QLabel(f"{tab_idx + 1:02d}")
        num_lbl.setStyleSheet(
            "background-color: #715A5A; color: #FFFFFF; font-size: 11px; "
            "font-weight: 700; border-radius: 6px; padding: 2px 8px;"
        )
        top.addWidget(num_lbl)

        name_lbl = QLabel(name)
        name_lbl.setStyleSheet("font-size: 14px; font-weight: 700; color: #FFFFFF;")
        top.addWidget(name_lbl)
        top.addStretch()

        if tab_idx > 0:
            open_btn = QPushButton("Open Tab")
            open_btn.setCursor(Qt.PointingHandCursor)
            open_btn.setStyleSheet("""
                QPushButton {
                    background-color: #37353E;
                    color: #D3DAD9;
                    border: 1px solid #715A5A;
                    border-radius: 6px;
                    padding: 4px 12px;
                    font-size: 11px;
                    font-weight: 600;
                }
                QPushButton:hover {
                    background-color: #715A5A;
                    color: #FFFFFF;
                }
            """)
            open_btn.clicked.connect(lambda checked=False, i=tab_idx: self.tab_requested.emit(i))
            top.addWidget(open_btn)

        lay.addLayout(top)

        # What it is
        sum_lbl = QLabel(summary)
        sum_lbl.setStyleSheet("font-size: 12px; color: #D3DAD9; font-weight: 500;")
        sum_lbl.setWordWrap(True)
        lay.addWidget(sum_lbl)

        # Steps
        for step in steps:
            s_lbl = QLabel(f"•  {step}")
            s_lbl.setStyleSheet("font-size: 12px; color: #B8C0BF; padding-left: 6px;")
            s_lbl.setWordWrap(True)
            lay.addWidget(s_lbl)

        # Result
        res_lbl = QLabel(result)
        res_lbl.setStyleSheet(
            "font-size: 12px; color: #E2C6C6; font-weight: 600; padding-top: 2px;"
        )
        res_lbl.setWordWrap(True)
        lay.addWidget(res_lbl)

        return card

    def _filter_cards(self, text: str) -> None:
        q = text.strip().lower()
        for card, blob in self._cards:
            card.setVisible(not q or q in blob)
