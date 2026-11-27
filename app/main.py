"""
ReverseExe Desktop Workstation Main Entry Point
Hardened with Anti-Debugging & Code Integrity Shield
"""

import sys
import os

# Ensure src/ is on python path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(os.path.dirname(CURRENT_DIR), "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from PySide6.QtWidgets import QApplication
from reversex.ui.main_window import ReverseXMainWindow
from reversex.core.anti_tamper import PrivacyAndSecurityShield


def main():
    print("[+] Starting ReverseExe Desktop Workstation...")

    # Runtime Anti-Debug & Integrity Validation
    is_debugged, debug_msg = PrivacyAndSecurityShield.detect_active_debugger()
    if is_debugged:
        print(f"[!] Security Alert: {debug_msg}")
    else:
        print("[+] Anti-Tamper Shield: Active (No debugger detected)")

    app = QApplication(sys.argv)
    app.setApplicationName("ReverseExe")
    app.setOrganizationName("ReverseExe Security Workstation")

    print("[+] Creating ReverseExeMainWindow...")
    window = ReverseXMainWindow()
    print("[+] Showing window maximized...")
    window.showMaximized()
    window.raise_()
    window.activateWindow()
    print("[+] Window shown, entering event loop...")

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
