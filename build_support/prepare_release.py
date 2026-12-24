# ruff: noqa: E501
"""Stage and package the v0.2.0 Windows release candidate."""

from __future__ import annotations

import csv
import hashlib
import shutil
import tarfile
import zipfile
from pathlib import Path

from build_source_archive import build_source_archive

REPO = Path(__file__).resolve().parents[1]
DIST = REPO / "dist" / "DevEnvDoctor"
OLD_RELEASE = Path(r"D:\Projects\Archive\DevEnvDoctor\release\final-release-20261224")
OLD_PACKAGE = OLD_RELEASE / "v0.1.1-package-extracted" / "DevEnvDoctor"
OLD_SOURCE_ZIP = OLD_RELEASE / "DevEnvDoctor-v0.1.1-third-party-sources.zip"
OPENSSL_TAR = Path(r"D:\Projects\DevEnvDoctor-v0.2.0-validation\openssl-3.0.18.tar.gz")
OPENSSL_SHA256 = "d80c34f5cf902dccf1f1b5df5ebb86d0392e37049e5d73df1b3abae72e4ffe8b"
RELEASE_ROOT = Path(r"D:\Projects\DevEnvDoctor-v0.2.0-release-20261224")
STAGE = RELEASE_ROOT / "DevEnvDoctor"
PACKAGE_ZIP = RELEASE_ROOT / "DevEnvDoctor-v0.2.0-windows-x64.zip"
SOURCE_ZIP = RELEASE_ROOT / "DevEnvDoctor-v0.2.0-third-party-sources.zip"
ASSET_SUMS = RELEASE_ROOT / "SHA256SUMS.txt"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _replace_version(value: str) -> str:
    return value.replace("0.1.1", "0.2.0")


def _stage_package() -> None:
    if STAGE.exists():
        raise SystemExit(f"Release stage already exists: {STAGE}")
    RELEASE_ROOT.mkdir(parents=True, exist_ok=True)
    shutil.copytree(DIST, STAGE)
    shutil.copytree(OLD_PACKAGE / "licenses", STAGE / "licenses")
    shutil.copy2(OLD_PACKAGE / "EMBEDDED_COMPONENTS.csv", STAGE / "EMBEDDED_COMPONENTS.csv")
    shutil.copy2(REPO / "CHANGELOG.md", STAGE / "CHANGELOG.md")
    for name in ("README.txt", "SOURCE_CODE.txt", "THIRD_PARTY_NOTICES.txt"):
        shutil.copy2(REPO / "build_support" / "release_docs" / name, STAGE / name)
    _add_openssl_materials()


def _add_openssl_materials() -> None:
    license_dir = STAGE / "licenses" / "OpenSSL"
    license_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(OPENSSL_TAR, "r:gz") as archive:
        member = archive.getmember("openssl-3.0.18/LICENSE.txt")
        extracted = archive.extractfile(member)
        if extracted is None:
            raise SystemExit("OpenSSL LICENSE.txt could not be read.")
        (license_dir / "LICENSE.txt").write_bytes(extracted.read())

    component_path = STAGE / "EMBEDDED_COMPONENTS.csv"
    with component_path.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    fieldnames = list(rows[0].keys())
    rows.append(
        {
            "component": "OpenSSL",
            "version": "3.0.18",
            "container": "_internal/libcrypto-3-x64.dll; _internal/libssl-3-x64.dll; _internal/libcrypto-3.dll; _internal/libssl-3.dll",
            "inclusion_scope": "runtime payload; OpenSSL 3.0.18 binaries used by the CPython 3.13.9 runtime",
            "license_expression": "Apache-2.0",
            "source_sha256": OPENSSL_SHA256,
            "notice_evidence": "licenses/CPython/LICENSE.txt; licenses/OpenSSL/LICENSE.txt; source-materials/openssl-3.0.18.tar.gz",
            "coverage": "PASS_LICENSE_AND_SOURCE",
            "gap": "Source added in v0.2.0; runtime version unchanged",
        }
    )
    with component_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _manifest_rows() -> list[dict[str, str]]:
    with (OLD_PACKAGE / "LICENSE_MANIFEST.csv").open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _update_manifest() -> None:
    rows = _manifest_rows()
    by_file = {row["file"]: row for row in rows}
    new_files = sorted(
        path.relative_to(STAGE).as_posix() for path in STAGE.rglob("*") if path.is_file()
    )

    for row in rows:
        for key, value in list(row.items()):
            row[key] = _replace_version(value)
        file = row["file"]
        path = STAGE / Path(file)
        if not path.is_file():
            if file not in {"LICENSE_MANIFEST.csv", "SHA256SUMS.txt"}:
                by_file.pop(file, None)
            continue
        if row.get("sha256") != "EXCLUDED_CIRCULAR_REFERENCE":
            row["sha256"] = _sha256(path)
            row["size_bytes"] = str(path.stat().st_size)

    for file in new_files:
        if file in by_file:
            continue
        path = STAGE / file
        if file == "SHA256SUMS.txt":
            continue
        if file.lower().endswith((".dll", ".pyd", ".exe")):
            data = {
                "file": file,
                "sha256": _sha256(path),
                "size_bytes": str(path.stat().st_size),
                "artifact_type": "runtime_payload",
                "component": "OpenSSL"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "Application",
                "version": "3.0.18"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "0.2.0",
                "license": "Apache-2.0 + applicable notices"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "MIT",
                "license_evidence": "licenses/CPython/LICENSE.txt"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "licenses/DevEnvDoctor/MIT.txt",
                "source_materials": "OpenSSL 3.0.18 runtime DLL from the CPython 3.13.9 installation; CPython aggregate OpenSSL notice"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "Application source",
                "immediate_origin": "Exact file from the local CPython 3.13.9 installation"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "PyInstaller COLLECT",
                "provenance_scope": "Not asserted byte-identical to the Windows embeddable package; notice text staged"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "Current payload SHA",
                "status": "PASS_OPENSSL_NOTICE_STAGED"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "PASS_APPLICATION_MIT",
                "remaining_gap": "Covered by CPython aggregate OpenSSL notice"
                if "ssl" in file.lower() or "crypto" in file.lower()
                else "None recorded",
            }
        else:
            data = {
                "file": file,
                "sha256": _sha256(path),
                "size_bytes": str(path.stat().st_size),
                "artifact_type": "license_or_documentation",
                "component": "Documentation / license material",
                "version": "0.2.0 release candidate",
                "license": "MIT application; separately licensed components retain their notices",
                "license_evidence": "licenses/DevEnvDoctor/MIT.txt; THIRD_PARTY_NOTICES.txt",
                "source_materials": "SOURCE_CODE.txt",
                "immediate_origin": "Release candidate material preparation",
                "provenance_scope": "Current payload SHA",
                "status": "PASS_TEXT_OR_INDEX_PRESENT",
                "remaining_gap": "No independent legal clearance implied",
            }
        by_file[file] = data
        rows.append(data)

    rows = list(by_file.values())
    for row in rows:
        file = row["file"]
        if "libcrypto" in file or "libssl" in file:
            row["license_evidence"] = "licenses/CPython/LICENSE.txt; licenses/OpenSSL/LICENSE.txt"
            row["source_materials"] = (
                f"{row['source_materials']}; DevEnvDoctor-v0.2.0-third-party-sources.zip "
                "(source-materials/openssl-3.0.18.tar.gz)"
            )
            if file.endswith("-x64.dll"):
                row["status"] = "PASS_OPENSSL_LICENSE_AND_SOURCE"
                row["remaining_gap"] = "Source and license included; no independent legal review"
        if file == "licenses/OpenSSL/LICENSE.txt":
            row.update(
                {
                    "component": "OpenSSL",
                    "version": "3.0.18",
                    "license": "Apache-2.0",
                    "license_evidence": "licenses/OpenSSL/LICENSE.txt",
                    "source_materials": "DevEnvDoctor-v0.2.0-third-party-sources.zip (source-materials/openssl-3.0.18.tar.gz)",
                    "status": "PASS_TEXT_OR_INDEX_PRESENT",
                }
            )
    rows.sort(key=lambda row: row["file"])
    fieldnames = list(rows[0].keys())
    with (STAGE / "LICENSE_MANIFEST.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _sha_sums() -> None:
    sums = []
    for path in sorted(STAGE.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            sums.append(f"{_sha256(path)}  {path.relative_to(STAGE).as_posix()}")
    (STAGE / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")


def _zip_package() -> None:
    if PACKAGE_ZIP.exists():
        PACKAGE_ZIP.unlink()
    with zipfile.ZipFile(
        PACKAGE_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as archive:
        for path in sorted(STAGE.rglob("*")):
            if path.is_file():
                archive.write(path, arcname="DevEnvDoctor/" + path.relative_to(STAGE).as_posix())


def _copy_source_archive() -> None:
    build_source_archive(OLD_SOURCE_ZIP, OPENSSL_TAR, SOURCE_ZIP)


def _release_checksums() -> None:
    lines = []
    for name in (
        PACKAGE_ZIP.name,
        SOURCE_ZIP.name,
        "RELEASE-NOTES.md",
    ):
        path = RELEASE_ROOT / name
        lines.append(f"{_sha256(path)}  {name}")
    ASSET_SUMS.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    _stage_package()
    _update_manifest()
    _sha_sums()
    _zip_package()
    _copy_source_archive()
    shutil.copy2(REPO / "docs" / "release-0.2.0.md", RELEASE_ROOT / "RELEASE-NOTES.md")
    _release_checksums()
    print("Package:", PACKAGE_ZIP)
    print("Source:", SOURCE_ZIP)
    print("Checksums:", ASSET_SUMS)


if __name__ == "__main__":
    main()
