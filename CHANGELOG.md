# Changelog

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
