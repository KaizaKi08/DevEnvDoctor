from pathlib import Path


PROJECT_ROOT = Path(SPECPATH).resolve()
SOURCE_ROOT = str(PROJECT_ROOT / "src")


def merge_toc(*tocs):
    merged = {}
    for toc in tocs:
        for entry in toc:
            merged[entry[0]] = entry
    return list(merged.values())


def filter_packaged_binaries(toc):
    """Keep only the binaries distributed with the Windows candidate."""
    excluded_qt_binaries = {
        "pyside6/qt6virtualkeyboard.dll",
        "pyside6/plugins/platforminputcontexts/qtvirtualkeyboardplugin.dll",
        "pyside6/qt6pdf.dll",
        "pyside6/plugins/imageformats/qpdf.dll",
    }
    # Windows provides the UCRT and API sets. Install Microsoft's x64 v14
    # Redistributable separately on systems that need the Visual C++ runtime.
    system_runtime_dlls = {
        "msvcp140.dll",
        "msvcp140_1.dll",
        "msvcp140_2.dll",
        "ucrtbase.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
    }
    filtered = []
    for entry in toc:
        destination, source, entry_type = entry
        destination_path = Path(destination)
        binary_name = destination_path.name.lower()
        source_path = Path(source)
        source_parts = tuple(part.lower() for part in source_path.parts)
        is_poppler_icu = (
            entry_type == "BINARY"
            and source_path.name.lower() == "icuuc.dll"
            and len(source_parts) >= 4
            and source_parts[-4:] == ("poppler", "library", "bin", "icuuc.dll")
        )
        is_excluded_qt_binary = (
            entry_type == "BINARY"
            and destination_path.as_posix().lower() in excluded_qt_binaries
        )
        is_system_runtime = entry_type == "BINARY" and (
            binary_name in system_runtime_dlls
            or (
                binary_name.startswith(("api-ms-win-core-", "api-ms-win-crt-"))
                and binary_name.endswith(".dll")
            )
        )
        if not (is_poppler_icu or is_excluded_qt_binary or is_system_runtime):
            filtered.append(entry)
    return filtered


gui_analysis = Analysis(
    [str(PROJECT_ROOT / "src" / "dev_env_doctor" / "main.py")],
    pathex=[SOURCE_ROOT],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[str(PROJECT_ROOT / "build_support" / "capture_diagnostic_path.py")],
    excludes=["setuptools", "_distutils_hack"],
    noarchive=False,
    optimize=0,
)
gui_pyz = PYZ(gui_analysis.pure)
gui_exe = EXE(
    gui_pyz,
    gui_analysis.scripts,
    [],
    exclude_binaries=True,
    name="DevEnvDoctor",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)

worker_analysis = Analysis(
    [str(PROJECT_ROOT / "src" / "dev_env_doctor" / "core" / "scan_worker_entry.py")],
    pathex=[SOURCE_ROOT],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["setuptools", "_distutils_hack"],
    noarchive=False,
    optimize=0,
)
worker_pyz = PYZ(worker_analysis.pure)
worker_exe = EXE(
    worker_pyz,
    worker_analysis.scripts,
    [],
    exclude_binaries=True,
    name="DevEnvDoctorWorker",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)

COLLECT(
    gui_exe,
    worker_exe,
    merge_toc(
        filter_packaged_binaries(gui_analysis.binaries),
        filter_packaged_binaries(worker_analysis.binaries),
    ),
    merge_toc(gui_analysis.datas, worker_analysis.datas),
    strip=False,
    upx=False,
    name="DevEnvDoctor",
)
