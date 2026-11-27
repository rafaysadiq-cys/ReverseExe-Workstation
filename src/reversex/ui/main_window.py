"""
ReverseX Workstation — Modern Refined Reverse Engineering Workstation
Engineered with clean borderless panels, plain inline header metadata, and sleek left rail.
Integrated with Format Identification Gate (PE vs ELF), Interactive Call Graph,
AI Reverse Engineering Assistant, and Safe Dynamic Analysis Monitor.
"""

import os
from typing import Optional, Dict, Any, List

from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QSplitter,
    QStackedWidget,
    QListWidget,
    QListWidgetItem,
    QDockWidget,
    QFileDialog,
    QMessageBox,
    QStatusBar,
    QLabel,
    QPushButton,
    QMenuBar,
    QMenu,
    QTextEdit,
    QFrame,
    QSizePolicy,
    QDialog,
)
from PySide6.QtGui import QIcon, QAction, QFont, QDragEnterEvent, QDropEvent
from PySide6.QtCore import Qt, QSize

from reversex.core.file_intelligence.detector import analyze_file_profile
from reversex.core.file_intelligence.strings import extract_strings
from reversex.formats.pe.parser import PEParser
from reversex.formats.elf.parser import ELFParser
from reversex.formats.gate import identify_binary_format, FormatIdentificationResult
from reversex.disassembly.engine import DisassemblyEngine
from reversex.disassembly.xrefs import XrefEngine
from reversex.decompilation.decompiler import DecompilerEngine
from reversex.binary.patcher import BinaryPatcher
from reversex.ai.assistant import AIAssistantEngine
from reversex.dynamic.monitor import DynamicAnalysisEngine

from reversex.ui.theme import DARK_THEME_QSS
from reversex.ui.branding import LogoBannerWidget, get_app_icon
from reversex.ui.components import BurgerToggle, RadialBladeSpinner, PillButton
from reversex.ui.widgets.welcome_view import WelcomeViewWidget
from reversex.ui.widgets.overview_view import OverviewViewWidget
from reversex.ui.widgets.hex_view import HexViewerWidget
from reversex.ui.widgets.sections_view import SectionsViewWidget
from reversex.ui.widgets.imports_view import ImportsViewWidget
from reversex.ui.widgets.disasm_view import DisassemblyViewWidget
from reversex.ui.widgets.cfg_graph_view import CFGGraphWidget
from reversex.ui.widgets.node_graph_view import InteractiveNodeGraphWidget
from reversex.ui.widgets.decompiler_view import DecompilerViewWidget
from reversex.ui.widgets.ai_assistant_view import AIAssistantViewWidget
from reversex.ui.widgets.dynamic_view import DynamicAnalysisViewWidget
from reversex.ui.widgets.twin_view import BehaviorTwinViewWidget
from reversex.ui.widgets.report_view import ExecutiveReportWidget
from reversex.intelligence.behavior_twin.twin import DigitalBehaviorTwin
from reversex.core.anti_tamper import PrivacyAndSecurityShield
from reversex.ui.widgets.functions_view import FunctionsViewWidget
from reversex.ui.widgets.strings_view import StringsViewWidget
from reversex.ui.widgets.xrefs_view import XrefsViewWidget
from reversex.ui.widgets.patcher_view import PatcherWidget
from reversex.ui.widgets.format_gate_dialog import FormatGateDialog


class ReverseXMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("ReverseExe — Universal Reverse Engineering Workstation")
        self.resize(1440, 920)

        # Enable Drag and Drop
        self.setAcceptDrops(True)

        # Apply Modern Clean Theme
        self.setStyleSheet(DARK_THEME_QSS)

        # Core Engines
        self.disasm_engine = DisassemblyEngine(arch_str="x86_64")
        self.xref_engine = XrefEngine()
        self.decompiler_engine = DecompilerEngine()
        self.ai_engine = AIAssistantEngine()
        self.dynamic_engine = DynamicAnalysisEngine()
        self.patcher: Optional[BinaryPatcher] = None

        # Binary State
        self.current_file_path: Optional[str] = None
        self.pe_parser: Optional[PEParser] = None
        self.elf_parser: Optional[ELFParser] = None
        self.format_result: Optional[FormatIdentificationResult] = None
        self.current_instructions: List[Dict[str, Any]] = []
        self.current_blocks: List[Dict[str, Any]] = []
        self.all_functions: List[Dict[str, Any]] = []
        self.imports_map: Dict[int, str] = {}

        # Setup branding & UI
        self._setup_branding()
        self._init_menu_bar()
        self._init_header_banner()
        self._init_central_layout()
        self._init_docks()
        self._init_status_bar()

        # On initial boot, hide bottom dock so the landing screen is completely clean
        self.dock_bottom.hide()

        self.log_event("ReverseExe Workstation ready. Drag & drop a target binary or click Open.")

    def _setup_branding(self) -> None:
        self.setWindowIcon(get_app_icon())

    def _init_menu_bar(self) -> None:
        menubar = self.menuBar()
        menubar.setVisible(False)  # Hidden on Start / Welcome page until a target binary is loaded

        # File Menu
        file_menu = menubar.addMenu("&File")

        act_open = QAction("&Open Target Binary...", self)
        act_open.setShortcut("Ctrl+O")
        act_open.setShortcutContext(Qt.ApplicationShortcut)
        act_open.triggered.connect(self._on_open_target)
        file_menu.addAction(act_open)

        act_close = QAction("&Close Target", self)
        act_close.triggered.connect(self._close_target)
        file_menu.addAction(act_close)

        file_menu.addSeparator()

        act_exit = QAction("E&xit", self)
        act_exit.setShortcut("Alt+F4")
        act_exit.triggered.connect(self.close)
        file_menu.addAction(act_exit)

        # View Menu (Disabled on Welcome screen until a target binary is loaded)
        self.view_menu = menubar.addMenu("&View")
        self.view_menu.setEnabled(False)
        nav_shortcuts = [
            ("&Overview && Triage", "F1", 1),
            ("&Section Headers", "F12", 2),
            ("&Imports && Dynamic APIs", "F11", 3),
            ("&Strings Listing", "F9", 4),
            ("&Functions && Symbols", "F8", 5),
            ("&Disassembly Listing", "F2", 6),
            ("&Control Flow Graph (CFG)", "Space", 7),
            ("&Interactive Call Graph", "F4", 8),
            ("&C Pseudocode (Decompiler)", "F5", 9),
            ("&Hex Viewer && Patcher", "F3", 10),
            ("&Behavior Analysis", "F10", 11),
            ("&Vulnerability && Exploit Audit", "F6", 12),
            ("&Dynamic Sandbox (ANY.RUN)", "F7", 13),
            ("&Executive Audit Report", "Ctrl+R", 14),
        ]
        for name, shortcut, idx in nav_shortcuts:
            act = QAction(name, self)
            act.setShortcut(shortcut)
            act.triggered.connect(lambda checked=False, i=idx: self._switch_view(i))
            self.view_menu.addAction(act)

        self.view_menu.addSeparator()
        act_console = QAction("Toggle &Console / Xrefs", self)
        act_console.setShortcut("Ctrl+`")
        act_console.triggered.connect(self._toggle_bottom_dock)
        self.view_menu.addAction(act_console)

        # Help Menu
        help_menu = menubar.addMenu("&Help")
        act_about = QAction("&About ReverseExe...", self)
        act_about.triggered.connect(self._on_about)
        help_menu.addAction(act_about)

    def _init_header_banner(self) -> None:
        self.header_banner = QFrame()
        self.header_banner.setObjectName("HeaderBanner")
        self.header_banner.setFixedHeight(52)
        self.header_banner.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.header_banner.setVisible(False)  # Hidden on Welcome screen until a target binary is loaded
        h_layout = QHBoxLayout(self.header_banner)
        h_layout.setContentsMargins(16, 0, 16, 0)
        h_layout.setSpacing(12)
        h_layout.setAlignment(Qt.AlignVCenter)

        # 1. Collapsible Sidebar Hamburger Toggle (Hidden on Welcome until binary is loaded)
        self.burger_btn = BurgerToggle(self)
        self.burger_btn.setVisible(False)
        self.burger_btn.clicked.connect(self._toggle_sidebar)
        h_layout.addWidget(self.burger_btn)

        # 2. Branded Logo Banner (ReverseX Logo + Title + Status Badge)
        self.brand_banner = LogoBannerWidget(self, icon_size=28)
        self.lbl_binary_title = self.brand_banner.lbl_title
        h_layout.addWidget(self.brand_banner)

        # 3. Radial Blade Spinner for Async Operations
        self.spinner = RadialBladeSpinner(self, size=20)
        h_layout.addWidget(self.spinner)

        h_layout.addStretch()

        # 5. Action Buttons (Outline Pill Design)
        self.btn_close_target = PillButton("Close Target", self, is_primary=False)
        self.btn_close_target.setVisible(False)
        self.btn_close_target.clicked.connect(self._close_target)
        h_layout.addWidget(self.btn_close_target)

        btn_open = PillButton("Open Target Binary (Ctrl+O)", self, is_primary=True)
        btn_open.setObjectName("PrimaryBtn")
        btn_open.clicked.connect(self._on_open_target)
        h_layout.addWidget(btn_open)

    def _toggle_sidebar(self) -> None:
        """
        Toggles the left navigation sidebar visibility via the BurgerToggle button.
        """
        is_collapsed = self.burger_btn.isChecked()
        self.nav_list.setVisible(not is_collapsed)

    def _init_central_layout(self) -> None:
        container = QWidget()
        main_vbox = QVBoxLayout(container)
        main_vbox.setContentsMargins(0, 0, 0, 0)
        main_vbox.setSpacing(0)

        # Add top banner with stretch 0
        main_vbox.addWidget(self.header_banner, 0)

        # Horizontal body with Left Navigation Rail + Central Stack
        self.body_splitter = QSplitter(Qt.Horizontal)
        self.body_splitter.setHandleWidth(1)

        # 1. Left Navigation Sidebar
        self.nav_list = QListWidget()
        self.nav_list.setObjectName("NavSidebar")
        self.nav_list.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        self.nav_items = [
            "Welcome / Start",
            "Overview & Triage (F1)",
            "Section Headers (F12)",
            "Imports & Dynamic APIs (F11)",
            "Strings Listing (F9)",
            "Functions & Symbols (F8)",
            "Disassembly Listing (F2)",
            "Control Flow Graph (Space)",
            "Interactive Call Graph (F4)",
            "C Pseudocode (F5)",
            "Hex Viewer & Patcher (F3)",
            "Behavior Analysis (F10)",
            "Vulnerability Audit (F6)",
            "Dynamic Sandbox (F7)",
            "Executive Audit Report",
            "Guide",
        ]

        for item_text in self.nav_items:
            item = QListWidgetItem(item_text)
            self.nav_list.addItem(item)

        self.nav_list.currentRowChanged.connect(self._on_nav_changed)
        self.nav_list.setVisible(False)  # Hidden on initial Welcome screen until target binary is loaded
        self.body_splitter.addWidget(self.nav_list)

        # 2. Central Stacked Views
        self.stack = QStackedWidget()

        # Page 0: Welcome / Start
        self.view_welcome = WelcomeViewWidget(self)
        self.view_welcome.open_requested.connect(self._on_open_target)
        self.view_welcome.feature_clicked.connect(self._switch_view)
        self.view_welcome.recent_file_selected.connect(self.load_target_binary)
        self.stack.addWidget(self.view_welcome)

        # Page 1: Overview & Triage
        self.view_overview = OverviewViewWidget(self)
        self.stack.addWidget(self.view_overview)

        # Page 2: Section Headers
        self.view_sections = SectionsViewWidget(self)
        self.view_sections.section_selected.connect(self._on_string_chosen)
        self.stack.addWidget(self.view_sections)

        # Page 3: Imports & Dynamic APIs
        self.view_imports = ImportsViewWidget(self)
        self.stack.addWidget(self.view_imports)

        # Page 4: Strings Listing
        self.view_strings = StringsViewWidget(self)
        self.view_strings.string_selected.connect(self._on_string_chosen)
        self.stack.addWidget(self.view_strings)

        # Page 5: Functions & Symbols
        self.view_functions = FunctionsViewWidget(self)
        self.view_functions.function_selected.connect(self._on_function_chosen)
        self.stack.addWidget(self.view_functions)

        # Page 6: Disassembly Listing
        self.view_disasm = DisassemblyViewWidget(self)
        self.stack.addWidget(self.view_disasm)

        # Page 7: Control Flow Graph (CFG)
        self.view_cfg = CFGGraphWidget(self)
        self.stack.addWidget(self.view_cfg)

        # Page 8: Interactive Call Graph
        self.view_node_graph = InteractiveNodeGraphWidget(self)
        self.stack.addWidget(self.view_node_graph)

        # Page 9: Pseudocode Decompiler
        self.view_decompiler = DecompilerViewWidget(self)
        self.stack.addWidget(self.view_decompiler)

        # Page 10: Hex & Patcher (Split view)
        hex_patch_container = QWidget()
        hp_layout = QVBoxLayout(hex_patch_container)
        hp_layout.setContentsMargins(0, 0, 0, 0)
        hp_splitter = QSplitter(Qt.Vertical)
        hp_splitter.setHandleWidth(8)
        hp_splitter.setStyleSheet("QSplitter::handle { background: transparent; }")
        self.view_hex = HexViewerWidget(self)
        self.view_patcher = PatcherWidget(self)
        self.view_hex.byte_selected.connect(self.view_patcher.set_active_offset)
        hp_splitter.addWidget(self.view_hex)
        hp_splitter.addWidget(self.view_patcher)
        hp_splitter.setSizes([560, 190])
        hp_splitter.setStretchFactor(0, 3)
        hp_splitter.setStretchFactor(1, 1)
        hp_layout.addWidget(hp_splitter)
        self.stack.addWidget(hex_patch_container)

        # Page 11: Behavior Analysis (Digital Behavior Twin)
        self.view_twin = BehaviorTwinViewWidget(self)
        self.stack.addWidget(self.view_twin)

        # Page 12: Vulnerability & CVE Audit
        self.view_ai = AIAssistantViewWidget(self)
        self.stack.addWidget(self.view_ai)

        # Page 13: Dynamic Sandbox Monitor
        self.view_dynamic = DynamicAnalysisViewWidget(self)
        self.stack.addWidget(self.view_dynamic)

        # Page 14: Executive Forensic Audit Report
        self.view_report = ExecutiveReportWidget(self)
        self.stack.addWidget(self.view_report)

        # Page 15: Interactive User Guide
        from reversex.ui.widgets.guide_view import GuideViewWidget
        self.view_guide = GuideViewWidget(self)
        self.view_guide.tab_requested.connect(self.nav_list.setCurrentRow)
        self.stack.addWidget(self.view_guide)

        self.body_splitter.addWidget(self.stack)
        self.body_splitter.setSizes([215, 1225])
        self.body_splitter.setStretchFactor(0, 0)
        self.body_splitter.setStretchFactor(1, 1)

        main_vbox.addWidget(self.body_splitter, 1)
        self.setCentralWidget(container)

        # Default to Welcome Page
        self.nav_list.setCurrentRow(0)

    def _init_docks(self) -> None:
        # Bottom Dock: Compact Cross References & Console Log
        self.dock_bottom = QDockWidget("Cross-References (Xrefs) | Console Output", self)
        self.dock_bottom.setFeatures(QDockWidget.DockWidgetClosable | QDockWidget.DockWidgetMovable)
        
        dock_container = QWidget()
        dc_layout = QHBoxLayout(dock_container)
        dc_layout.setContentsMargins(4, 4, 4, 4)

        dock_splitter = QSplitter(Qt.Horizontal)

        # Xrefs Widget
        self.widget_xrefs = XrefsViewWidget(self)
        self.widget_xrefs.xref_navigated.connect(self._jump_to_address)
        dock_splitter.addWidget(self.widget_xrefs)

        # Log
        self.txt_log = QTextEdit()
        self.txt_log.setReadOnly(True)
        self.txt_log.setFont(QFont("Consolas", 10))
        dock_splitter.addWidget(self.txt_log)

        dock_splitter.setStretchFactor(0, 1)
        dock_splitter.setStretchFactor(1, 1)

        dc_layout.addWidget(dock_splitter)
        self.dock_bottom.setWidget(dock_container)
        self.addDockWidget(Qt.BottomDockWidgetArea, self.dock_bottom)

        # Compact height constraint
        self.resizeDocks([self.dock_bottom], [120], Qt.Vertical)

    def _init_status_bar(self) -> None:
        # Bottom status bar removed for a cleaner, distraction-free workspace
        self.lbl_status = QLabel(self)
        self.lbl_status.hide()
        self.statusBar().setVisible(False)

    def _toggle_bottom_dock(self) -> None:
        self.dock_bottom.setVisible(not self.dock_bottom.isVisible())

    def log_event(self, message: str) -> None:
        from datetime import datetime, timezone
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S.%f")[:-3]
        self.txt_log.append(f"[{ts}] {message}")

    def _on_nav_changed(self, row: int) -> None:
        if 0 <= row < self.stack.count():
            self.stack.setCurrentIndex(row)
            if not self.current_file_path and row != 0:
                tab_name = self.nav_items[row] if row < len(self.nav_items) else ""
                self.lbl_status.setText(f"ReverseExe Ready | Viewing {tab_name} (Open target binary to populate analysis)")

    def _switch_view(self, index: int) -> None:
        self.nav_list.setCurrentRow(index)

    # ==================== Drag & Drop Handling ====================

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        urls = event.mimeData().urls()
        if urls:
            file_path = urls[0].toLocalFile()
            if os.path.exists(file_path):
                self.load_target_binary(file_path)

    # ==================== Core Reverse Engineering Flow ====================

    def _on_open_target(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Target Binary to Reverse Engineer",
            "",
            "All Executables (*.exe *.dll *.sys *.bin *.so *.elf);;PE Files (*.exe *.dll *.sys);;ELF Files (*.elf *.so);;All Files (*.*)",
        )
        if not path:
            return
        self.load_target_binary(path)

    def _close_target(self) -> None:
        if hasattr(self, "view_hex") and hasattr(self.view_hex, "canvas"):
            self.view_hex.canvas.close_file()

        self.current_file_path = None
        self.pe_parser = None
        self.elf_parser = None
        self.format_result = None
        self.current_instructions = []
        self.current_blocks = []
        self.all_functions = []
        self.imports_map = {}

        self.lbl_binary_title.setText("ReverseExe")
        self.btn_close_target.setVisible(False)
        self.setWindowTitle("ReverseExe — Universal Reverse Engineering Workstation")

        # Restore pure Welcome state (hide sidebar, header banner, menu bar, status bar)
        self.menuBar().setVisible(False)
        self.header_banner.setVisible(False)
        self.nav_list.setVisible(False)
        self.burger_btn.setVisible(False)
        self.statusBar().setVisible(False)
        self.view_menu.setEnabled(False)
        self.nav_list.setCurrentRow(0)
        self.dock_bottom.hide()
        self.lbl_status.setText("ReverseExe Ready | Air-Gapped Local Engine | Zero Telemetry")

    def load_target_binary(self, file_path: str, prompt_gate: bool = True, record_history: bool = True) -> bool:
        """
        Loads, identifies binary format (PE vs ELF), and disassembles target binary
        across all views with 100% authentic data.
        """
        if not os.path.exists(file_path):
            return False

        filename = os.path.basename(file_path)

        # 1. Binary Format Identification Gate
        fmt_result = identify_binary_format(file_path)
        self.format_result = fmt_result

        if prompt_gate:
            dlg = FormatGateDialog(fmt_result, filename, self)
            if dlg.exec() != QDialog.Accepted:
                self.log_event("Binary load cancelled by user at Format Gate.")
                return False

        self.current_file_path = file_path
        self.menuBar().setVisible(True)
        self.header_banner.setVisible(True)
        self.nav_list.setVisible(True)
        self.burger_btn.setVisible(True)
        self.burger_btn.setChecked(False)
        self.view_menu.setEnabled(True)
        self.setWindowTitle(f"ReverseExe — [{filename}]")

        # 2. Update Header Banner (elide long SHA-256 filenames cleanly)
        display_fname = filename if len(filename) <= 36 else f"{filename[:16]}...{filename[-12:]}"
        self.lbl_binary_title.setText(display_fname)
        self.lbl_binary_title.setToolTip(file_path)
        self.btn_close_target.setVisible(True)
        self.log_event(f"Loaded binary target: {file_path} (Detected: {fmt_result.display_name})")

        # 3. Attach Patcher & Virtual Hex Viewer
        self.view_patcher.attach_file(file_path)
        self.view_hex.load_file(file_path)

        # 4. Extract Real Strings
        with open(file_path, "rb") as f:
            raw_bytes = f.read(512 * 1024)
        strings_list = extract_strings(raw_bytes, min_length=4)
        self.view_strings.populate_strings(strings_list)

        try:
            profile = analyze_file_profile(file_path)

            if fmt_result.recommended_pipeline == "elf":
                # ELF Pipeline
                self.elf_parser = ELFParser(file_path)
                self.pe_parser = None
                summary = self.elf_parser.get_summary()
                sections = self.elf_parser.get_sections()
                imports = self.elf_parser.get_imports()
                code_sec = self.elf_parser.get_executable_section_data()
                ep_va = summary["entry_point_va"]
                ep_bytes = self.elf_parser.get_raw_entrypoint_bytes(512)
            else:
                # PE Pipeline
                self.pe_parser = PEParser(file_path)
                self.elf_parser = None
                summary = self.pe_parser.get_summary()
                sections = self.pe_parser.get_sections()
                imports = self.pe_parser.get_imports()
                code_sec = self.pe_parser.get_executable_section_data()
                ep_va = summary["entry_point_va"]
                ep_bytes = self.pe_parser.get_raw_entrypoint_bytes(512)

            self.view_sections.populate_sections(sections)
            self.view_imports.populate_imports(imports)
            self.view_overview.populate_overview(profile, summary, sections, import_count=len(imports))

            arch_str = summary.get("architecture", "x86_64")

            # Build Imports Map
            self.imports_map = {imp["rva"]: f"{imp['library']}!{imp['function']}" for imp in imports if imp.get("rva")}

            # Configure architecture
            self.disasm_engine = DisassemblyEngine(arch_str)

            # 5. Discover Real Functions
            self.all_functions = []

            # Entry Point Function
            if ep_bytes:
                ep_insns = self.disasm_engine.disassemble_bytes(ep_bytes, base_address=ep_va)
                ep_blocks = self.disasm_engine.partition_basic_blocks(ep_insns)
                self.all_functions.append({
                    "name": "entry_point",
                    "start_address": ep_va,
                    "start_hex": f"0x{ep_va:08X}",
                    "instructions": ep_insns,
                    "basic_block_count": len(ep_blocks),
                    "is_entry_point": True,
                    "is_exported": False,
                })

            if code_sec and len(code_sec["data"]) > 0:
                discovered = self.disasm_engine.discover_functions(
                    code_sec["data"][:64 * 1024],
                    base_address=code_sec["va"],
                    max_functions=80,
                )
                self.all_functions.extend(discovered)

            self.view_functions.populate_functions(self.all_functions)

            # Load entry point into Disassembly, CFG, and Decompiler
            if self.all_functions:
                self._load_function_into_views(self.all_functions[0])

            # 6. Populate Interactive Node Graph
            self.view_node_graph.populate_graph(self.all_functions, imports)

            # 7. Populate Behavior Analysis (Digital Behavior Twin)
            twin = DigitalBehaviorTwin(filename)
            twin_data = twin.build_from_pe(summary, sections, imports)
            self.view_twin.populate_twin(twin_data)

            # 8. Attach to Security Audit View
            self.view_ai.populate_functions(self.all_functions, self.imports_map)

            # 9. Attach to Dynamic Analysis Monitor
            self.view_dynamic.attach_binary(file_path, self.current_instructions)

            # 10. Generate Executive Forensic Audit Report
            vulns = getattr(self.view_ai, "current_analysis", None)
            vuln_list = vulns.vulnerabilities if vulns else []
            self.view_report.generate_report(
                file_path=file_path,
                profile=profile,
                summary=summary,
                sections=sections,
                imports=imports,
                vulns=vuln_list,
                behavior_twin_data=twin_data,
            )

            # 11. Persist analysis metadata to local SQLite database
            if record_history:
                self.view_welcome.history_store.record_analysis(
                    file_path=file_path,
                    filename=filename,
                    sha256=profile.get("hashes", {}).get("sha256", ""),
                    format_name=fmt_result.display_name,
                    architecture=arch_str,
                    entropy=profile.get("entropy", 0.0),
                    sections_count=len(sections),
                    imports_count=len(imports),
                    functions_count=len(self.all_functions),
                )
                self.view_welcome.refresh_recent_files()

            self.lbl_status.setText(f"Reversing: {filename} ({arch_str}) | Entry: 0x{ep_va:08X}")
            self.log_event(f"Analysis complete: {len(self.all_functions)} functions, {len(imports)} imports, {len(strings_list)} strings.")
            
            # Switch to Overview & Triage View (Row 1) immediately after Welcome
            self.nav_list.setCurrentRow(1)
            return True

        except Exception as e:
            self.log_event(f"Loaded raw/unstructured binary: {str(e)}")
            self.nav_list.setCurrentRow(10)  # Switch to Hex View
            return True

    def _on_function_chosen(self, func_data: Dict[str, Any]) -> None:
        self._load_function_into_views(func_data)
        self.nav_list.setCurrentRow(6)  # Jump to Disassembly Listing

    def _load_function_into_views(self, func_data: Dict[str, Any]) -> None:
        func_name = func_data["name"]
        start_addr = func_data["start_address"]
        insns = func_data.get("instructions", [])

        self.current_instructions = insns
        self.current_blocks = self.disasm_engine.partition_basic_blocks(insns)

        # 1. Update Disassembly Table
        self.view_disasm.populate_instructions(insns)

        # 2. Update CFG Graph
        self.view_cfg.render_blocks(self.current_blocks)

        # 3. Index Xrefs
        self.xref_engine.index_instructions(insns)
        xrefs_to_func = self.xref_engine.get_xrefs_to(start_addr)
        self.widget_xrefs.display_xrefs(func_name, xrefs_to_func)

        # 4. Decompile to C
        decompiled_c = self.decompiler_engine.decompile_function(
            func_name,
            start_addr,
            insns,
            self.current_blocks,
            self.imports_map,
        )
        self.view_decompiler.set_pseudocode(decompiled_c)

    def _on_string_chosen(self, offset: int) -> None:
        self.view_hex.canvas.jump_to_offset(offset)
        self.nav_list.setCurrentRow(10)  # Switch to Hex View

    def _jump_to_address(self, address: int) -> None:
        for idx, insn in enumerate(self.current_instructions):
            if insn["address"] == address:
                self.view_disasm.table.selectRow(idx)
                self.nav_list.setCurrentRow(6)  # Disassembly view
                return

    def _on_about(self) -> None:
        from reversex.ui.widgets.about_dialog import AboutReverseExeDialog
        AboutReverseExeDialog(self).exec()
