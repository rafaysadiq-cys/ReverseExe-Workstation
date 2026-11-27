"""
ReverseX Modern Minimalist Workstation Theme System
Engineered from the ground up with Nielsen Norman Group UI ergonomics
and strict 4-color aesthetic:
  - Base Workspace Canvas:   #37353E (Dark Slate Charcoal)
  - Surfaces & Containers:   #44444E (Muted Grey Slate)
  - Accent Tone & Focus:     #715A5A (Vintage Mauve Accent)
  - High-Contrast Text/Line: #D3DAD9 (Pale Sage / Silver Grey)
"""

REVERSEX_THEME_QSS = """
/* ============================================================
   ReverseX Universal Modern Workstation Global Stylesheet
   ============================================================ */

* {
    outline: none;
}

QWidget {
    background-color: #37353E;
    color: #D3DAD9;
    font-family: -apple-system, "Segoe UI", "Inter", "SF Pro Text", Roboto, sans-serif;
    font-size: 12px;
}

QMainWindow {
    background-color: #37353E;
}

/* Strict Global Label Reset: Zero Unwanted Borders */
QLabel, QLabel:disabled, QLabel:hover, QFrame QLabel, QWidget QLabel {
    background-color: transparent;
    color: #D3DAD9;
    border: none;
    border-radius: 0px;
    padding: 0px;
    margin: 0px;
}

/* ==================== Top Header Banner ==================== */
#HeaderBanner {
    background-color: #37353E;
    border-bottom: 1px solid #44444E;
    min-height: 52px;
    max-height: 52px;
    padding: 0px 16px;
}

#TargetBreadcrumb {
    background: transparent;
    color: #9FA8A7;
    font-size: 11px;
    font-weight: 500;
    border: none;
    padding: 0px 6px;
}

/* ==================== Left Activity Rail / Sidebar ==================== */
#NavSidebar {
    background-color: #37353E;
    border: none;
    border-right: 1px solid #44444E;
    min-width: 205px;
    max-width: 225px;
    padding: 10px 6px;
    outline: 0;
}

#NavSidebar::item {
    height: 35px;
    padding-left: 14px;
    padding-right: 12px;
    margin: 2px 2px;
    color: #9FA8A7;
    font-size: 12px;
    font-weight: 500;
    border: none;
    border-radius: 6px;
    background-color: transparent;
    outline: none;
}

#NavSidebar::item:hover {
    background-color: #44444E;
    color: #D3DAD9;
    border-radius: 6px;
}

#NavSidebar::item:selected {
    background-color: #715A5A;
    color: #FFFFFF;
    font-weight: 600;
    border-radius: 6px;
    border: none;
}

/* ==================== Menu Bar & Context Menus ==================== */
QMenuBar {
    background-color: #37353E;
    border-bottom: 1px solid #44444E;
    color: #D3DAD9;
    padding: 2px 10px;
    font-size: 12px;
}

QMenuBar::item {
    background: transparent;
    padding: 4px 12px;
    border-radius: 6px;
    margin: 2px;
}

QMenuBar::item:selected {
    background-color: #44444E;
    color: #FFFFFF;
}

QMenu {
    background-color: #37353E;
    border: 1px solid #565664;
    border-radius: 8px;
    color: #D3DAD9;
    padding: 6px;
}

QMenu::item {
    padding: 6px 24px 6px 14px;
    border-radius: 6px;
}

QMenu::item:selected {
    background-color: #715A5A;
    color: #FFFFFF;
}

QMenu::separator {
    height: 1px;
    background: #44444E;
    margin: 4px 6px;
}

/* ==================== Tooltips ==================== */
QToolTip {
    background-color: #44444E;
    color: #D3DAD9;
    border: 1px solid #715A5A;
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 11px;
}

/* ==================== Data Tables & Tree Views ==================== */
QTableView, QTableWidget, QTreeView, QListWidget {
    background-color: #37353E;
    alternate-background-color: #3B3943;
    border: 1px solid #44444E;
    border-radius: 8px;
    color: #D3DAD9;
    gridline-color: #44444E;
    selection-background-color: #5A494C;
    selection-color: #FFFFFF;
    outline: 0;
}

QTableView::item:selected, QTableWidget::item:selected {
    background-color: #5A494C;
    color: #FFFFFF;
    border: none;
}

QTableView::item:focus, QTableWidget::item:focus {
    outline: none;
    border: none;
}

QHeaderView::section {
    background-color: #44444E;
    color: #D3DAD9;
    border: none;
    border-bottom: 1px solid #565664;
    border-right: 1px solid #37353E;
    padding: 7px 10px;
    font-weight: 600;
    text-transform: uppercase;
    font-size: 10px;
    letter-spacing: 0.5px;
}

/* ==================== Standard & Action Buttons ==================== */
QPushButton {
    background-color: #44444E;
    border: 1.5px solid #565664;
    border-radius: 16px;
    color: #D3DAD9;
    padding: 5px 16px;
    font-size: 11px;
    font-weight: 500;
}

QPushButton:hover {
    background-color: #52525F;
    border-color: #D3DAD9;
    color: #FFFFFF;
}

QPushButton:pressed {
    background-color: #715A5A;
    border-color: #715A5A;
    color: #FFFFFF;
}

QPushButton:disabled {
    background-color: #3B3942;
    border-color: #44444E;
    color: #7A7A88;
}

/* Primary Action Pill Button */
#PrimaryBtn {
    background-color: #715A5A;
    border: 1.5px solid #D3DAD9;
    border-radius: 16px;
    color: #FFFFFF;
    font-weight: 600;
    padding: 5px 18px;
    letter-spacing: 0.5px;
}

#PrimaryBtn:hover {
    background-color: #836969;
    border-color: #FFFFFF;
}

#PrimaryBtn:pressed {
    background-color: #5A4747;
}

/* ==================== Text Inputs & Code Editors ==================== */
QLineEdit, QTextEdit, QPlainTextEdit {
    background-color: #44444E;
    border: 1px solid #565664;
    border-radius: 6px;
    color: #D3DAD9;
    padding: 5px 10px;
    font-size: 12px;
}

QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus {
    border: 1.5px solid #715A5A;
    background-color: #3F3D47;
}

/* ==================== Group Boxes & Cards ==================== */
QGroupBox {
    border: 1px solid #44444E;
    border-radius: 10px;
    margin-top: 14px;
    padding-top: 14px;
    font-weight: 600;
    color: #D3DAD9;
    background-color: #44444E;
}

QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    padding: 0 8px;
    color: #D3DAD9;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.5px;
}

/* ==================== Docks & Status Bar ==================== */
QDockWidget {
    color: #D3DAD9;
    font-weight: 600;
}

QDockWidget::title {
    background-color: #37353E;
    border-top: 1px solid #44444E;
    border-bottom: 1px solid #44444E;
    padding: 6px 12px;
    color: #9FA8A7;
    font-size: 11px;
}

QStatusBar {
    background-color: #37353E;
    border-top: 1px solid #44444E;
    color: #D3DAD9;
    min-height: 32px;
    max-height: 32px;
    padding: 0px 10px;
}

QStatusBar::item {
    border: none;
    background: transparent;
}

/* ==================== Splitters & Scrollbars ==================== */
QSplitter::handle {
    background-color: #44444E;
}

QSplitter::handle:horizontal {
    width: 2px;
}

QSplitter::handle:vertical {
    height: 2px;
}

QScrollBar:vertical {
    background: transparent;
    width: 6px;
    margin: 2px 0px;
    border: none;
}

QScrollBar::handle:vertical {
    background: #5E5E6C;
    min-height: 28px;
    border-radius: 3px;
    border: none;
}

QScrollBar::handle:vertical:hover {
    background: #715A5A;
}

QScrollBar::handle:vertical:pressed {
    background: #8B7070;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
    width: 0px;
    background: none;
    border: none;
}

QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
    border: none;
}

QScrollBar:horizontal {
    background: transparent;
    height: 6px;
    margin: 0px 2px;
    border: none;
}

QScrollBar::handle:horizontal {
    background: #5E5E6C;
    min-width: 28px;
    border-radius: 3px;
    border: none;
}

QScrollBar::handle:horizontal:hover {
    background: #715A5A;
}

QScrollBar::handle:horizontal:pressed {
    background: #8B7070;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
    height: 0px;
    background: none;
    border: none;
}

QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
    border: none;
}

QAbstractScrollArea::corner {
    background: transparent;
    border: none;
}

/* ==================== Tab Widgets ==================== */
QTabWidget::pane {
    border: 1px solid #44444E;
    border-radius: 8px;
    background-color: #37353E;
}

QTabBar::tab {
    background-color: transparent;
    border: none;
    padding: 7px 16px;
    margin: 4px 2px;
    font-weight: 500;
    color: #9FA8A7;
    font-size: 12px;
    border-radius: 14px;
}

QTabBar::tab:selected {
    background-color: #715A5A;
    color: #FFFFFF;
    font-weight: 600;
    border-radius: 14px;
}

QTabBar::tab:hover:!selected {
    background-color: #44444E;
    color: #D3DAD9;
}

/* ==================== ComboBox & Progress ==================== */
QComboBox {
    background-color: #44444E;
    border: 1px solid #565664;
    border-radius: 6px;
    color: #D3DAD9;
    padding: 4px 10px;
    font-size: 11px;
}

QComboBox:hover {
    border-color: #6E6E7C;
}

QComboBox QAbstractItemView {
    background-color: #37353E;
    border: 1px solid #565664;
    color: #D3DAD9;
    selection-background-color: #715A5A;
    selection-color: #FFFFFF;
    padding: 4px;
}

QProgressBar {
    background-color: #44444E;
    border: 1px solid #565664;
    border-radius: 6px;
    text-align: center;
    color: #D3DAD9;
    font-size: 10px;
}

QProgressBar::chunk {
    background-color: #715A5A;
    border-radius: 5px;
}
"""

MINIMAL_WORKSTATION_THEME_QSS = REVERSEX_THEME_QSS
DARK_THEME_QSS = REVERSEX_THEME_QSS
