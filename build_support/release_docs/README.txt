DevEnv Doctor 0.2.0 — Windows x64 public beta (pre-release)
AI Coding Environment Doctor

DevEnv Doctor is a local, read-only diagnostics tool for a Windows AI coding
environment. The GUI checks Codex CLI, Claude Code CLI, Python, Git, Node.js,
npm, npx, uv and uvx locations; PATH entries; Codex/Claude MCP configuration;
and the Codex configuration file metadata.

The v0.2.0 public beta adds static MCP configuration diagnostics:
JSON/TOML syntax, structure and field types, required transport fields,
command/script/cwd/interpreter paths, virtual-environment integrity, environment
variable references, duplicate/conflicting cross-scope definitions and disabled
servers. It does not start MCP servers, execute configured commands, run
npx/uvx, install packages, or contact remote URLs.

Installation
1. Extract the complete DevEnvDoctor folder to a local fixed drive.
2. Run DevEnvDoctor.exe. Keep the complete folder together. Do not launch
   DevEnvDoctorWorker.exe directly.
3. Use a normal, non-elevated account. Windows 11 x64 is the supported platform;
   clean Windows guest validation for v0.2.0 is not complete.
4. A clean Windows installation needs an official Microsoft Visual C++ v14
   Redistributable (x64). Version 14.52.37025 was used for v0.1.1 validation.
   The application does not install it and does not modify PATH, the registry,
   accounts, or system settings.
5. No separate Python installation is required.

Usage
- Choose "Run scan" (or "开始扫描") to run a read-only scan.
- Select a project folder to check project-level MCP configuration. Only the
  selected directory is accessed; no recursive project scan is performed.
- Filter by category or status. The "Actionable items only" option focuses on
  warnings, errors and unconfirmed items.
- Select a result to see evidence, possible causes, impact, repair steps,
  installation location (redacted) and official documentation.
- Cancelling a scan or closing the window requests asynchronous cleanup. If
  cleanup cannot be confirmed, the application blocks further scans and
  automatic closing instead of reporting success.
- JSON and HTML export are disabled by default. Diagnostic data is not uploaded.
- npm, Codex CLI and Claude Code CLI are discovery-only when version execution
  is not permitted. Untrusted or unverified executables are reported without
  version queries.

Privacy
- No telemetry, online model, remote MCP connection, or automatic repair.
- No MCP Server start, configured-command execution, npx/uvx install, or
  configuration modification.
- Raw configuration is not passed to the GUI, IPC, logs or reports. Only a
  reviewed allowlist of diagnostic fields is extracted. API keys, tokens,
  passwords, Authorization headers, cookies and credential files are not read
  or displayed. Environment-variable checks test presence only; values are not
  read or shown.
- Configuration files are read only from fixed local volumes after path,
  reparse-point and size checks. UNC paths, symlinks/reparse points and
  oversized files are refused or reported as unverified.

Validation
- Unit tests, GUI smoke tests, Ruff checks and a fresh PyInstaller Windows x64
  build were executed: 1854 passed, 4 skipped; Ruff checks passed.
- The native Windows IPC/Job integration suite was run in a medium-integrity,
  filtered administrator token (TokenElevation=0, administrator SID deny-only):
  14 passed. This is not a true standard-user account.
- The extracted v0.2.0 package was run in the same filtered token: a normal scan
  completed with 19 diagnostics; cancellation showed the cancelled state and
  confirmed cleanup; the application exited; no DevEnvDoctor or Worker process
  remained.
- True standard-user validation and clean Windows guest validation were NOT
  performed for v0.2.0; those results are NOT_VERIFIED, not passed. The v0.1.1
  clean-guest validation does not establish v0.2.0 GUI/Worker behavior.
- This is a public beta pre-release, not the stable/Latest release. Windows 10 is
  not declared supported.
- The accepted A+C TOCTOU residual-risk policy from v0.1.1 is unchanged; this
  is not an atomic-launch guarantee or protection against malicious same-user,
  administrator or kernel attackers.

Known limitations
- Diagnostic rule text is currently English; main-window labels are available
  in Chinese and English.
- MCP checks are static; they do not prove that a server will start or that a
  remote service is reachable.
- Codex project-level configuration is loaded only for trusted projects; trust
  state is not verified.
- Command and environment findings can differ from the environment used by the
  AI client; uncertain findings are marked suspected.
- Only the components shipped in this package are covered by its notices.

License and source
- DevEnv Doctor is licensed under the MIT License
  (licenses/DevEnvDoctor/MIT.txt).
- Third-party notices are in THIRD_PARTY_NOTICES.txt. License texts, component
  and file maps are in licenses/.
- Qt 6.12.0 / PySide6 6.12.0 / Shiboken 6.12.0 are used under LGPLv3. The
  complete corresponding source archives are supplied in the companion
  DevEnvDoctor-v0.2.0-third-party-sources.zip (source-materials/...), which
  must be distributed with this package. The archive retains the v0.1.1 source
  payload for those unchanged libraries and adds the official OpenSSL 3.0.18
  source for the OpenSSL runtime DLLs. See SOURCE_CODE.txt for replacement and
  relinking instructions.
- Mesa 11.2.2 / LLVM 3.6.2 notices and source archives are included for the
  software OpenGL renderer opengl32sw.dll. CPython 3.13.9, OpenSSL 3.0.18
  (Apache-2.0 license at licenses/OpenSSL/LICENSE.txt and source in the
  companion archive), Pydantic 2.13.5, pydantic-core 2.46.5 and PyInstaller
  6.22.3 notices are included.
- Do not remove or restrict the LGPL libraries' modification or debugging rights.
