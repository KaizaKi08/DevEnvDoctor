# Changelog

## v0.2.0 — 2026-12-24 Windows x64 public beta (pre-release)

- Repositioned the product as **DevEnv Doctor — AI Coding Environment Doctor** with a redesigned PySide6 dashboard: product positioning, indeterminate scan progress, normal/warning/error/unconfirmed cards, category and status filters, an actionable-only mode, a detail pane, and a Chinese/English UI toggle.
- Added AI coding environment diagnostics for Codex CLI, Claude Code CLI, npx, uv and uvx alongside the existing Python, Git, Node.js and npm checks. Discovery remains separate from version verification; untrusted or batch launchers are not executed.
- Added static MCP configuration diagnostics for Codex (`~/.codex/config.toml`, selected project `.codex/config.toml`) and Claude Code (`~/.claude.json`, selected project `.mcp.json`, project approval/disabled settings). Checks include JSON/TOML syntax, structure and field types, required transport fields, command/script/cwd/interpreter paths, virtual-environment integrity, environment-variable references, duplicate/conflicting cross-scope definitions, and disabled servers.
- Added deterministic fault explanations with evidence, possible causes, impact, repair steps, confidence (confirmed/suspected/unverified), category, and allowlisted official documentation links. No online model API is used.
- Added explicit project-folder selection. Project configuration is read only from the selected directory; no recursive disk scan is performed. The selected path is passed to the isolated Worker over the existing bounded scan protocol.
- Preserved the read-only/privacy boundary: no MCP server start, no configured-command execution, no `npx`/`uvx` install/download, no network contact for remote servers, no credential-file reads, no automatic repair, no telemetry, and no raw configuration passed to the GUI, IPC, logs, or reports.
- Extended the report schema and protocol with structured diagnostic fields while retaining strict allowlists, bounded lengths, and shared redaction. JSON/HTML export remains disabled by default.
- Added MCP and privacy regression tests, project-root protocol tests, GUI filter/language tests, and updated Codex/Claude/tool regression coverage.
- Added real GUI screenshots and an interaction GIF generated from a synthetic demo configuration; no real user path or credential is included.
- Prepared v0.2.0 release notes, license/third-party materials, and a Windows x64 portable candidate. Runtime dependency versions are unchanged from v0.1.1. The corresponding-source archive retains the v0.1.1 payload and adds the official OpenSSL 3.0.18 source for the OpenSSL runtime DLLs; a dedicated Apache-2.0 license text and manifest rows cover those DLLs.
- Verification: 1854 unit tests passed, 4 skipped; Ruff checks passed; a fresh local PyInstaller Windows x64 build passed; 14 native Windows IPC/Job integration tests passed under a filtered administrator token; targeted MCP, project-path, IPC, privacy and UNC no-network checks passed; the extracted package completed filtered-token scan, cancel, exit and no-leftover-process checks. True standard-user and clean Windows guest validation were not completed and remain `NOT_VERIFIED`. v0.2.0 is published as a GitHub Pre-release, not the Latest stable release.

## v0.1.1 — 2026-12-24 Windows x64 portable

- Replaced `os.access`-based executable mutation decisions with Windows Token/DACL access checks, conservative dangerous-privilege rejection and failure-closed handling.
- Corrected Job and pipe resource ownership and cleanup on partial startup, cancellation and exception paths. Worker exit alone does not establish Job emptiness.
- Added one-time standalone Worker DLL-search initialization and fail-closed external launch gating with a validated system working directory.
- Added pre-launch volume, file identity, metadata and ancestor permission snapshots. The maintainer accepted the bounded A+C residual-risk policy; this is not an atomic-launch guarantee or protection against malicious same-user, administrator or kernel attackers.
- Added per-scan cancellation and asynchronous window closing using existing Job cleanup, with cleanup-unknown states blocking further scans and automatic closing.
- Applied a single absolute deadline to partial IPC frame reads and writes.
- Corrected timeout classification and the GUI's fixed timeout summary; cancellation, timeout and cleanup-unknown results remain distinct.
- Captured diagnostic PATH before the frozen Qt startup hook changes it, preserving the existing snapshot bounds and restricted subprocess environments.
- Prepared a dual-EXE, windowed, onedir release and excluded unused setuptools and `_distutils_hack` runtime payloads without removing build-time dependencies.
- Unified source, project metadata and GUI versions. IPC/report schemas and default-disabled report export are unchanged.
- The frozen binaries were validated on a new Windows 11 x64 guest (Build 26300) under a local standard user, with no development Python and with the official VC++ v14 x64 14.52.37025 prerequisite: GUI/Qt startup, Worker READY/START/result, normal scan, cancellation, idle exit and early-scan close. Normal scan and cancellation confirmed Job zero and IPC/helper/parent resource cleanup; the early-close timing was operator-confirmed and its final Job/IPC log was not independently captured.
- Release preparation includes LGPLv3/GPL texts, the complete upstream license catalogue, a per-file BOM, third-party notices and corresponding-source replacement instructions. The exact static link map of the software renderer is not asserted; full Mesa/LLVM source and notices are supplied.
- Windows x64 portable release assets are published on GitHub Releases.

## v0.1.0

Source-only release.

- Added a Windows desktop interface for local diagnostics and Worker lifecycle status.
- Added bounded PATH discovery and trusted version checks for Python, Git, and Node.js. npm and Codex CLI checks are discovery-only.
- Added a metadata-only audit of the default Codex configuration file.
- Added fail-closed volume checks and separate restricted environments for the Worker and tool subprocesses.
- Added shared privacy filtering for GUI and reports. JSON and HTML file export remains disabled by default.
