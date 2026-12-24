# Install and use DevEnv Doctor 0.2.0

## Windows 11 x64 portable public beta (pre-release)

Download the release assets from the [v0.2.0 pre-release](https://github.com/KaizaKi08/DevEnvDoctor/releases/tag/v0.2.0). This is a GitHub Pre-release, not the Latest stable release; true standard-user and clean Windows guest validation remain `NOT_VERIFIED`.

1. Extract the complete `DevEnvDoctor` folder from `DevEnvDoctor-v0.2.0-windows-x64.zip` to a local fixed drive.
2. A clean Windows installation needs an official Microsoft Visual C++ v14 Redistributable (x64). Version 14.52.37025 was used for v0.1.1 validation. The application does not install it automatically.
3. Run `DevEnvDoctor.exe`. Do not launch `DevEnvDoctorWorker.exe` directly.
4. No separate Python installation is required.

The release is accompanied by a third-party source archive. Extract it into the same parent folder as `DevEnvDoctor`; it creates `source-materials/` for the corresponding Qt/PySide6/Shiboken, Mesa/LLVM, OpenSSL 3.0.18, pydantic-core and other recorded sources. CPython 3.13.9 is documented through its official binary correspondence and aggregate license/notices. See `SOURCE_CODE.txt`, `THIRD_PARTY_NOTICES.txt` and `licenses/` in the package.

## Run from source

1. Install Python 3.13 x64 with the Windows Python launcher.
2. Extract the source archive to a local fixed drive and open PowerShell in that folder.
3. Create a virtual environment, install the project and its dependencies from PyPI, and start the GUI.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple .
.\.venv\Scripts\python.exe -m dev_env_doctor.main
```

Choose **开始扫描** / **Run scan** and review the results. The technical diagnostics toggle reveals scan stages and cleanup states.

## Read the results

- **Found is not verified.** A discovered executable may be reported without a version if it cannot pass the existing trust/permission checks. Python, Git, Node.js, npx, uv and uvx version checks require a trusted executable; npm, Codex CLI and Claude Code CLI remain discovery-only when version execution is not permitted.
- **PATH** entries on unsupported or unverifiable volumes are skipped. The scan uses the PATH inherited by the GUI at launch, so restart the application after changing PATH.
- **Codex configuration** is checked in two ways: the default config file metadata and a static parse of the MCP table. The metadata rule reports file presence/safety; the MCP rules report configuration issues.
- **Claude Code configuration** is read from `~/.claude.json` for user and local scope, from the selected project's `.mcp.json` for project scope, and from the documented settings files for approval/disabled lists.
- **Project scope** is only checked after you select a project folder. Selecting a folder does not scan its subdirectories.
- **MCP remote URLs** are checked for syntax only. The application does not contact the remote service.
- **MCP commands** are never executed. The application does not run `npx`/`uvx` or install anything.
- JSON and HTML export remains disabled by default. Results can be reviewed in the application.

## Known limitations

- Diagnostic rule text is English; main-window labels are Chinese/English.
- Codex project-level configuration is effective only for trusted projects; trust state is not verified.
- Command and environment findings can differ from the environment used by the AI client; uncertain findings are marked suspected.
- MCP checks are static and do not prove that a server will start or that a remote service is reachable.
- Native IPC/Job integration tests passed under a filtered administrator token; true standard-user and clean Windows guest validation for v0.2.0 have not been completed (`NOT_VERIFIED`).
- Windows 10 is not declared supported.
- TOCTOU A+C is an accepted bounded residual risk; it is not an atomic-launch guarantee or protection against malicious same-user, administrator or kernel attackers.
