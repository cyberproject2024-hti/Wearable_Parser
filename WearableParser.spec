# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the WearableParser desktop app (folder-based / --onedir).

Build with:  .\\scripts\\build_desktop.ps1   (or: python -m PyInstaller --noconfirm --clean WearableParser.spec)
Output:      dist\\WearableParser\\WearableParser.exe  +  dist\\WearableParser\\_internal\\
Target:      < 120 MB on disk.
"""
from pathlib import PurePath, Path
import os

SPEC_ROOT = Path(SPECPATH).resolve()
bundled_datas = [
    (str(SPEC_ROOT / 'assets' / 'hti-logo.png'), 'assets'),
]

# Required forensic modules and desktop modules explicitly bundled
hidden_imports = [
    'smartwatch_fw',
    'smartwatch_fw.service',
    'smartwatch_fw.report_pdf',
    'reportlab',
    'smartwatch_fw.analysis',
    'smartwatch_fw.casestore',
    'smartwatch_fw.catalog',
    'smartwatch_fw.engines',
    'smartwatch_fw.explain',
    'smartwatch_fw.ingest',
    'smartwatch_fw.insights',
    'smartwatch_fw.profile',
    'smartwatch_fw.report',
    'smartwatch_fw.schema',
    'smartwatch_fw.settings',
    'smartwatch_fw.store',
    'smartwatch_fw.timeutil',
    'smartwatch_fw.tools',
    'openpyxl',
    'et_xmlfile',
    'desktop.workers',
    'desktop.custody_log',
    'desktop.pages.analysis_page',
    'desktop.pages.case_management',
    'desktop.pages.home',
    'desktop.pages.settings_page',
    'live_acquisition',
    'live_acquisition.audit',
    'live_acquisition.models',
    'live_acquisition.policy',
    'live_acquisition.service',
    'live_acquisition.adapters.android',
    'live_acquisition.adapters.ios',
]

# Packages the offline desktop app never uses. Excluding them here (rather than
# deleting files afterwards) keeps PyInstaller's dependency graph consistent.
excluded_modules = [
    # Heavy optional dependencies pulled in transitively by pandas/matplotlib
    'pyarrow', 'scipy', 'yaml', 'PyYAML', 'jinja2', 'markupsafe',
    'mpl_toolkits', 'IPython',  # note: fontTools is required (matplotlib.dviread)
    # Heavy unused image codecs in PIL (we only render 2D PNG figures)
    'PIL._avif', 'PIL._webp', 'PIL._imagingtk', 'PIL.ImageTk', 'PIL.AvifImagePlugin', 'PIL.WebPImagePlugin',
    # Development-only and unused optional dependencies
    'pytest', 'pytest_qt', 'requests', 'urllib3', 'certifi',
    'charset_normalizer',
    # Tk GUI toolkit
    'tkinter', 'Tkinter', '_tkinter',
    # Networking/TLS: the app is fully offline. SHA-256 custody hashing uses
    # CPython's built-in (HACL*) implementation, so OpenSSL (~7 MB) is not needed.
    'ssl', '_ssl', '_hashlib',
    # Interactive / developer-only stdlib modules
    'pydoc_data', 'pdb', 'numpy.f2py',
    # matplotlib renders report charts to PNG via Agg only
    'matplotlib.backends.backend_qt', 'matplotlib.backends.backend_qtagg',
    'matplotlib.backends.backend_qtcairo', 'matplotlib.backends.backend_qt5',
    'matplotlib.backends.backend_qt5agg', 'matplotlib.backends.qt_compat',
    'matplotlib.backends.backend_tkagg', 'matplotlib.backends.backend_tkcairo',
    'matplotlib.backends._backend_tk', 'matplotlib.backends.backend_webagg',
    'matplotlib.backends.backend_webagg_core', 'matplotlib.backends.backend_nbagg',
    'matplotlib.backends.backend_wx', 'matplotlib.backends.backend_wxagg',
    'matplotlib.backends.backend_gtk3', 'matplotlib.backends.backend_gtk4',
    'matplotlib.backends.backend_pdf', 'matplotlib.backends.backend_ps',
    'matplotlib.backends.backend_pgf', 'matplotlib.backends.backend_svg',
    'matplotlib.backends.backend_cairo',
    # Unused Qt modules
    'PySide6.QtNetwork', 'PySide6.QtQml', 'PySide6.QtQuick', 'PySide6.QtOpenGL',
    'PySide6.QtPdf', 'PySide6.QtVirtualKeyboard',
]

if os.environ.get('WEARABLEPARSER_INCLUDE_LIVE') == '1':
    hidden_imports.extend([
        'adbutils',
        'garmin_fit_sdk',
        'iphone_backup_decrypt',
        'pymobiledevice3',
        'paramiko',
    ])
    excluded_modules = [
        module for module in excluded_modules
        if module not in {'ssl', '_ssl', '_hashlib', 'requests', 'urllib3', 'certifi', 'charset_normalizer'}
    ]

a = Analysis(
    ['desktop/main.py'],
    pathex=['.'],
    binaries=[],
    datas=bundled_datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excluded_modules,
    noarchive=False,
    optimize=0,
)

# --- Binary pruning ----------------------------------------------------------
# Match on exact file names / top-level folders only. (A previous substring
# filter on 'scipy' silently removed numpy.libs\libscipy_openblas64_*.dll,
# numpy's own BLAS, which made the frozen app crash on startup.)
unneeded_binaries = {
    'opengl32sw.dll', 'd3dcompiler_47.dll',
    'qt6quick.dll', 'qt6qml.dll', 'qt6qmlmodels.dll', 'qt6qmlmeta.dll',
    'qt6qmlworkerscript.dll', 'qt6opengl.dll', 'qt6virtualkeyboard.dll',
    'qt6pdf.dll', 'qt6network.dll', 'qtnetwork.pyd',
    'libcrypto-3.dll', 'libssl-3.dll', 'libcrypto-3-x64.dll', 'libssl-3-x64.dll',
    'tcl86t.dll', 'tk86t.dll',
    # Qt plugins the widget UI never loads (PNG/ICO/SVG support is kept)
    'qdirect2d.dll', 'qtiff.dll', 'qjpeg.dll', 'qwebp.dll', 'qicns.dll',
    'qgif.dll', 'qpdf.dll', 'qtuiotouchplugin.dll',
}
excluded_top_dirs = {'pyarrow', 'pyarrow.libs', 'scipy', 'scipy.libs', 'tcl', 'tk', 'tcl8', '_tcl_data', '_tk_data'}


def _keep_binary(dest):
    path = PurePath(dest)
    name = path.name.lower()
    if name in unneeded_binaries or name.startswith(('_avif', '_webp', '_imagingtk')):
        return False
    return path.parts[0].lower() not in excluded_top_dirs


a.binaries = [b for b in a.binaries if _keep_binary(b[0])]

# --- Data pruning ------------------------------------------------------------
MPL_DATA = 'matplotlib/mpl-data/'
# Charts use the default DejaVu Sans family (+ mathtext cm fonts, LastResort fallback)
mpl_unneeded_prefixes = (
    MPL_DATA + 'sample_data/',
    MPL_DATA + 'images/',
    MPL_DATA + 'plot_directive/',
    MPL_DATA + 'fonts/afm/',
    MPL_DATA + 'fonts/pdfcorefonts/',
    MPL_DATA + 'fonts/ttf/stix',
    MPL_DATA + 'fonts/ttf/dejavuserif',
    MPL_DATA + 'fonts/ttf/dejavusansmono',
)


def _keep_data(dest):
    norm = PurePath(dest).as_posix().lower()
    if '.dist-info' in norm:
        return False
    if norm.startswith(mpl_unneeded_prefixes):
        return False
    if norm.startswith('pyside6/') and any(
        skip in norm for skip in ('translations', 'qtquick', '/qml/', 'virtualkeyboard')
    ):
        return False
    return True


a.datas = [d for d in a.datas if _keep_data(d[0])]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='WearableParser',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,  # UPX-packed Qt DLLs are fragile and trigger AV false positives
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    icon=str(SPEC_ROOT / 'assets' / 'hti-logo.ico'),
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='WearableParser',
)
