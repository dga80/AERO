# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_all

datas = []
binaries = []
hiddenimports = ['send2trash']
tmp_ret = collect_all('customtkinter')
datas += tmp_ret[0]
binaries += tmp_ret[1]
hiddenimports += tmp_ret[2]

icon_file = 'assets/AERO.icns' if os.path.exists('assets/AERO.icns') else None

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['pytest'],
    noarchive=False,
    optimize=1,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='AERO',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='AERO',
)
app = BUNDLE(
    coll,
    name='AERO.app',
    icon=icon_file,
    bundle_identifier='com.aero.systemcleaner',
    version='2.0.0',
    info_plist={
        'CFBundleName': 'AERO',
        'CFBundleDisplayName': 'AERO macOS',
        'CFBundleShortVersionString': '2.0.0',
        'CFBundleVersion': '2.0.0',
        'LSMinimumSystemVersion': '12.0',
        'NSHighResolutionCapable': True,
        'NSAppleEventsUsageDescription': (
            'AERO utiliza eventos de Finder para abrir, consultar o vaciar la Papelera '
            'y cerrar aplicaciones seleccionadas de forma segura.'
        ),
        'NSSystemAdministrationUsageDescription': (
            'AERO solicita permisos de administrador únicamente cuando decides purgar '
            'instantáneas locales de Time Machine o desactivar demonios globales sospechosos.'
        ),
    },
)
