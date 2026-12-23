# DevEnv Doctor

DevEnv Doctor v0.1.1 is a Windows desktop application for local, read-only checks of developer tools, PATH entries, and Codex configuration metadata. Results are shown in the PySide6 application.

The Windows x64 portable release is published on [GitHub Releases](https://github.com/KaizaKi08/DevEnvDoctor/releases/latest). The frozen v0.1.1 binaries were validated on a new Windows 11 x64 guest (Build 26300) under a local standard user, with no development Python installed and with the official Microsoft VC++ v14 x64 14.52.37025 prerequisite. The initial run without that runtime failed to load `python313.dll`; no zero-prerequisite compatibility is claimed.

## Download and install

1. Download `DevEnvDoctor-v0.1.1-windows-x64.zip` from [GitHub Releases](https://github.com/KaizaKi08/DevEnvDoctor/releases/latest).
2. A clean Windows 11 x64 installation needs an official Microsoft Visual C++ v14 Redistributable (x64). Version 14.52.37025 was used for validation. The application does not install it automatically and does not modify PATH, the registry, accounts, or system settings.
3. Extract the complete `DevEnvDoctor` folder to a local fixed drive and run `DevEnvDoctor.exe`. Keep the complete folder together and do not launch `DevEnvDoctorWorker.exe` directly.
4. No separate Python installation is required.

The release also provides `DevEnvDoctor-v0.1.1-third-party-sources.zip` and `SHA256SUMS.txt`. The source archive contains the official Qt/PySide6/Shiboken 6.12.0, Mesa 11.2.2, LLVM 3.6.2 and pydantic-core Rust crate sources. `THIRD_PARTY_NOTICES.txt`, `licenses/`, `LICENSE_MANIFEST.csv` and `SOURCE_CODE.txt` in the portable package document the component licenses, replacement/relinking route and corresponding source. The exact static link map of the software renderer is not asserted; full Mesa/LLVM source and notices are supplied. Keep the source archive available with the binary release.

## What it checks

- Python, Git, and Node.js discovery and version verification for executables that pass the local trust checks.
- npm and Codex CLI discovery. These checks use file metadata only.
- PATH diagnostics using a bounded snapshot of the desktop process's PATH.
- The presence and safety of the current user's default Codex `config.toml`, using metadata only.

JSON and HTML file export is disabled by default. See the [privacy and security notes](docs/security.md) for what the application reads and how it handles scan data.

During a scan, **取消扫描** requests cancellation. Closing the window also requests cancellation and waits asynchronously for confirmed process and resource cleanup. If cleanup cannot be confirmed, the application blocks further scans and automatic closing rather than reporting success.

External version queries require Worker DLL-search isolation, a validated system working directory, and repeated path, permission and file-identity checks. An unsafe or unknown check results in discovery only. The maintainer selected the A+C policy: retain these checks and discovery-only fallback while accepting the documented residual check/launch race. No protected-handle B architecture is implemented. This does not eliminate TOCTOU or claim resistance to malicious same-user processes, administrators or kernel attackers.

## Known limitations

- After cancellation, the primary status is correct, but the summary/empty state still says the scan failed (LOW wording issue).
- The technical diagnostics area can be clipped at 1024x768; the recorded full-terminal validation used 1920x1080.
- The close-while-scanning test does not cover every possible Worker phase; the early-close timing was operator-confirmed and its final Job/IPC state was not independently captured.
- Windows 10 is not declared supported.
- TOCTOU A+C is an accepted bounded residual risk; it is not an atomic-launch guarantee or protection against malicious same-user, administrator or kernel attackers.
- JSON/HTML export remains disabled; diagnostic data is not uploaded.

## Run from source on Windows

Use Windows 11 x64 with Python 3.13. From the extracted source folder, run these commands in PowerShell.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple .
.\.venv\Scripts\python.exe -m dev_env_doctor.main
```

Pip obtains PySide6, its Qt and Shiboken dependencies, and Pydantic from PyPI. In the application, choose **开始扫描**. See the [installation and usage guide](docs/installation.md) and the [changelog](CHANGELOG.md).

## Development

The project declares Python 3.11 as its minimum. Windows x64 with Python 3.13 is the development baseline.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -B -m pytest -q -p no:cacheprovider tests/unit
python -B -m ruff check src tests
python -B -m ruff format --check src tests
```

## License

DevEnv Doctor source code is licensed under the [MIT License](LICENSE). Third-party dependencies are available under their respective licenses. Qt 6.12.0 / PySide6 6.12.0 / Shiboken 6.12.0 are distributed under LGPLv3; Qt translations use the GPLv3/commercial route. The binary release includes the applicable license texts and the companion corresponding-source archive. Do not restrict modification or reverse engineering of the LGPL libraries.
