# PyInstaller spec for the self-contained x86_64 Windows Technical Alpha.

from pathlib import Path


ROOT = Path.cwd()

datas = [
    (str(ROOT / "templates"), "templates"),
    (str(ROOT / "criteria-packs"), "criteria-packs"),
    (str(ROOT / "schemas"), "schemas"),
    (str(ROOT / "migrations"), "migrations"),
]
ocr_root = ROOT / "runtime" / "ocr"
if ocr_root.is_dir():
    datas.append((str(ocr_root), "runtime/ocr"))

hiddenimports = [
    "ksecproof.api",
    "ksecproof.sqlite_store",
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.loops.asyncio",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.protocols.websockets.wsproto_impl",
    "uvicorn.lifespan.on",
]


a = Analysis(
    [str(ROOT / "src/ksecproof/windows_entry.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["pytest", "ruff", "psycopg_c", "psycopg_binary"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="K-SecProof",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="K-SecProof",
)
