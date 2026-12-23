# Install and use DevEnv Doctor 0.1.1

## Windows 11 x64 portable package

Download the release assets from [GitHub Releases](https://github.com/KaizaKi08/DevEnvDoctor/releases/latest).

1. Extract the complete `DevEnvDoctor` folder from `DevEnvDoctor-v0.1.1-windows-x64.zip` to a local fixed drive.
2. A clean Windows installation needs an official Microsoft Visual C++ v14 Redistributable (x64). Version 14.52.37025 was used for validation. The application does not install it automatically.
3. Run `DevEnvDoctor.exe`. Do not launch `DevEnvDoctorWorker.exe` directly.
4. No separate Python installation is required.

The release is accompanied by `DevEnvDoctor-v0.1.1-third-party-sources.zip`. Extract it into the same parent folder as `DevEnvDoctor`; it creates `source-materials/` for the corresponding Qt/PySide6/Shiboken, Mesa/LLVM and Rust crate sources. See `SOURCE_CODE.txt`, `THIRD_PARTY_NOTICES.txt` and `licenses/` in the package.

## Run from source

1. Install Python 3.13 x64 with the Windows Python launcher.
2. Extract the source archive to a local fixed drive and open PowerShell in that folder.
3. Create a virtual environment, install the project and its dependencies from PyPI, and start the GUI.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple .
.\.venv\Scripts\python.exe -m dev_env_doctor.main
```

Choose **开始扫描** and review the results. The **技术诊断** section shows scan progress and completion details.

## Read the results

- A discovered executable may be reported without a version if it cannot pass verification. Python, Git, and Node.js version checks require a trusted executable. npm and Codex CLI show discovery status.
- PATH entries on unsupported or unverifiable volumes are skipped. The scan uses the PATH inherited by the GUI at launch, so restart the application after changing PATH.
- The Codex configuration check reports whether the default file exists and whether its location and metadata can be verified. Details about accounts, authentication, and configuration contents are outside the scan.
- JSON and HTML export remains disabled. Results can be reviewed in the application.

## Known limitations

- After cancellation, the primary status is correct but the summary/empty state still says the scan failed.
- The technical diagnostics area can be clipped at 1024x768; the recorded full-terminal validation used 1920x1080.
- The close-while-scanning test does not cover every possible Worker phase.
- Windows 10 is not declared supported.
- TOCTOU A+C is an accepted bounded residual risk; it is not an atomic-launch guarantee or protection against malicious same-user, administrator or kernel attackers.
