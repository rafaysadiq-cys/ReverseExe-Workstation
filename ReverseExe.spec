# -*- mode: python ; coding: utf-8 -*-
import os
import sys

block_cipher = None

a = Analysis(
    ['app/main.py'],
    pathex=['src'],
    binaries=[],
    datas=[
        ('ReverseX Logo.png', '.'),
        ('ReverseX.ico', '.'),
    ],
    hiddenimports=[
        'reversex',
        'reversex.ui',
        'reversex.ui.main_window',
        'reversex.ui.branding',
        'reversex.ui.theme',
        'reversex.ui.widgets.about_dialog',
        'reversex.ui.widgets.guide_view',
        'reversex.ui.widgets.twin_view',
        'reversex.ui.widgets.report_view',
        'reversex.ui.widgets.welcome_view',
        'reversex.ui.widgets.overview_view',
        'reversex.ui.widgets.hex_view',
        'reversex.ui.widgets.sections_view',
        'reversex.ui.widgets.imports_view',
        'reversex.ui.widgets.disasm_view',
        'reversex.ui.widgets.cfg_graph_view',
        'reversex.ui.widgets.node_graph_view',
        'reversex.ui.widgets.decompiler_view',
        'reversex.ui.widgets.ai_assistant_view',
        'reversex.ui.widgets.dynamic_view',
        'reversex.core.anti_tamper',
        'reversex.intelligence.behavior_twin.twin',
        'capstone',
        'pefile',
        'networkx',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'unittest'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='ReverseExe',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
    icon='ReverseX.ico',
)
