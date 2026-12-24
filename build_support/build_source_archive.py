# ruff: noqa: E501
"""Build the v0.2.0 companion source archive.

The v0.1.1 source payload is retained, and the official OpenSSL 3.0.18 source
is added for the OpenSSL DLLs included in the Windows package.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OLD_SOURCE_ZIP = Path(
    r"D:\Projects\Archive\DevEnvDoctor\release\final-release-20261224\DevEnvDoctor-v0.1.1-third-party-sources.zip"
)
OUTPUT_ZIP = Path(
    r"D:\Projects\DevEnvDoctor-v0.2.0-release-20261224\DevEnvDoctor-v0.2.0-third-party-sources.zip"
)
OPENSSL_TAR = Path(r"D:\Projects\DevEnvDoctor-v0.2.0-validation\openssl-3.0.18.tar.gz")
OPENSSL_SHA256 = "d80c34f5cf902dccf1f1b5df5ebb86d0392e37049e5d73df1b3abae72e4ffe8b"

_README = """DevEnv Doctor v0.2.0 — corresponding third-party source

This archive accompanies DevEnvDoctor-v0.2.0-windows-x64.zip. Extract it into the
same parent folder as the DevEnvDoctor directory; it creates source-materials/.

Contents
- The v0.1.1 corresponding-source payload is retained: official Qt 6.12.0 module
  sources (qtbase, qtdeclarative, qtimageformats, qtsvg, qttools, qttranslations),
  official PySide6/Shiboken6 6.12.0 source, official Mesa 11.2.2 and LLVM 3.6.2
  sources for the software renderer, and 103 upstream Rust crate archives named
  by the pydantic-core all-targets SBOM.
- Added for v0.2.0: official OpenSSL 3.0.18 source, openssl-3.0.18.tar.gz. This is
  the corresponding upstream source for the OpenSSL 3.0.18 runtime DLLs in the
  Windows package, including the newly included libcrypto-3-x64.dll and
  libssl-3-x64.dll.
- source-index.json and SHA256SUMS.txt identify every archive.

Correspondence
The Qt/PySide6/Shiboken binaries are the official 6.12.0 wheel components; the
application applies no patches to those libraries. The Mesa/LLVM archives are the
official releases for the software renderer. The Rust crate set is a conservative
all-targets superset, not a claim that every crate is linked into the Windows
extension. The OpenSSL source archive is the official 3.0.18 release; its SHA-256
is recorded in source-index.json and SHA256SUMS.txt. The OpenSSL DLLs are the
OpenSSL 3.0.18 binaries used by the CPython 3.13.9 runtime; the package also
contains CPython/OpenSSL license notice correspondence in licenses/CPython/.

License texts
LGPL-3.0-only, GPL-3.0-only, GPL-2.0-only, Qt-GPL-exception-1.0 and other SPDX
texts are included in the binary package under licenses/upstream-catalogue/.
OpenSSL's Apache-2.0 license text is included in the package at
licenses/OpenSSL/LICENSE.txt and in the OpenSSL source archive. See
THIRD_PARTY_NOTICES.txt and SOURCE_CODE.txt in the binary package for notices and
LGPL replacement/relinking instructions.

Keep this source archive available with the binary release for as long as the
applicable licenses require.
"""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_source_archive(
    old_zip: Path = OLD_SOURCE_ZIP,
    openssl_tar: Path = OPENSSL_TAR,
    output_zip: Path = OUTPUT_ZIP,
) -> None:
    if _sha256_file(openssl_tar) != OPENSSL_SHA256:
        raise SystemExit("OpenSSL source SHA-256 does not match the official checksum.")
    if not old_zip.is_file():
        raise SystemExit(f"Missing v0.1.1 source archive: {old_zip}")
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    if output_zip.exists():
        output_zip.unlink()

    with zipfile.ZipFile(old_zip) as source:
        with zipfile.ZipFile(
            output_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
        ) as target:
            hashes: dict[str, str] = {}
            for entry in source.infolist():
                if entry.is_dir():
                    continue
                name = entry.filename
                if name in {
                    "source-materials/README-CORRESPONDING-SOURCE.txt",
                    "source-materials/source-index.json",
                    "source-materials/SHA256SUMS.txt",
                }:
                    continue
                with source.open(entry) as src, target.open(name, "w") as dst:
                    digest = hashlib.sha256()
                    while chunk := src.read(1024 * 1024):
                        dst.write(chunk)
                        digest.update(chunk)
                hashes[name.removeprefix("source-materials/")] = digest.hexdigest()

            readme = _README.encode("utf-8")
            target.writestr("source-materials/README-CORRESPONDING-SOURCE.txt", readme)
            hashes["README-CORRESPONDING-SOURCE.txt"] = hashlib.sha256(readme).hexdigest()

            index_body = source.read("source-materials/source-index.json").decode("utf-8")
            index = json.loads(index_body)
            index.append(
                {
                    "file": "openssl-3.0.18.tar.gz",
                    "sha256": OPENSSL_SHA256,
                    "scope": "official OpenSSL 3.0.18 source (Apache-2.0); corresponding source for the OpenSSL 3.0.18 runtime DLLs distributed in the Windows package, including libcrypto-3-x64.dll and libssl-3-x64.dll",
                }
            )
            index_bytes = (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            target.writestr("source-materials/source-index.json", index_bytes)
            hashes["source-index.json"] = hashlib.sha256(index_bytes).hexdigest()

            target.write(openssl_tar, "source-materials/openssl-3.0.18.tar.gz")
            hashes["openssl-3.0.18.tar.gz"] = OPENSSL_SHA256

            sums = "".join(f"{hash_value}  {name}\n" for name, hash_value in sorted(hashes.items()))
            target.writestr("source-materials/SHA256SUMS.txt", sums.encode("utf-8"))


def main() -> None:
    build_source_archive()
    print("Source archive:", OUTPUT_ZIP)


if __name__ == "__main__":
    main()
