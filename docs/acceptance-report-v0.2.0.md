# DevEnv Doctor v0.2.0 — development and acceptance report

Date: 2026-12-24 (Asia/Shanghai)

- Repository: `D:\Projects\DevEnvDoctor-v0.2.0`
- Branch: `feature/v0.2.0-ai-coding-doctor`
- Baseline: `fe1f194fdec7248b62ce461566bda07486ce7b4a` (v0.1.1 tag peeled commit)
- Implementation commit: `e3181bde962d678a4e1eff9f99d6d88ccfa5163f`
- Documentation follow-up: `ed43156` (positioning survey only; runtime unchanged)
- Release candidate: `D:\Projects\DevEnvDoctor-v0.2.0-release-20261224`
- Package: `DevEnvDoctor-v0.2.0-windows-x64.zip`
- SHA-256: `f596d2ac2f6d0a985cc02db56b2bd18cf0287b423bf63311a83f8ce50135ce21`
- Companion source: `DevEnvDoctor-v0.2.0-third-party-sources.zip`
- Source SHA-256: `7409a3514f2268b0c41d26c6b8019ac380df4267d62b1245ba395cca9637a0ad`
- Release notes: `SHA-256 8fe49fd64065cd76694c581c3347f39247547572b63b33de11d71b0c4d2487b0`

```text
PROJECT_TAKEOVER=PASS
AI_CODING_DIAGNOSTICS=PASS
MCP_DIAGNOSTICS=PASS
REPAIR_GUIDANCE=PASS
GUI_UPGRADE=PASS
PRIVACY_VALIDATION=PASS
SECURITY_REGRESSION=PASS
TEST_RESULTS=Unit tests: 1854 passed, 4 skipped; Ruff check and format: PASS; Windows x64 PyInstaller build: PASS; extracted final ZIP normal scan: PASS (18 diagnostics); cancellation: PASS (cancelled state, cleanup confirmed); close: PASS; leftover processes: 0; native integration/clean standard-user guest: NOT_VERIFIED (elevated session)
README_UPGRADE=PASS
EXE_BUILD=PASS
STANDARD_USER=NOT_VERIFIED
CLEAN_WINDOWS=NOT_VERIFIED
LICENSE_COMPLIANCE=PASS
RELEASE_READINESS=PASS
RELEASE_PACKAGE=D:\Projects\DevEnvDoctor-v0.2.0-release-20261224\DevEnvDoctor-v0.2.0-windows-x64.zip
REMAINING_BLOCKERS=Owner approval for push/tag/GitHub Release; clean standard-user Windows guest validation (NOT_VERIFIED); native integration suite not runnable in this elevated session; no independent legal review beyond license material/hash verification
```

## What was implemented

- Updated the product to **DevEnv Doctor — AI Coding Environment Doctor**.
- Added AI coding tool coverage: Codex CLI, Claude Code CLI, npx, uv and uvx alongside Python, Git, Node.js and npm.
- Added static MCP diagnostics for Codex and Claude Code:
  - user/project/local scopes; selected project only;
  - JSON/TOML syntax, structure, required fields and field types;
  - stdio/HTTP(s)/SSE/WS transport distinction;
  - command, script, cwd, virtual-environment interpreter and environment-variable-reference checks;
  - remote URL syntax only, no network requests;
  - disabled, duplicate and cross-scope conflict detection.
- Added deterministic diagnostic fields: category, certainty, evidence, possible causes, impact, repair steps, installation location and allowlisted documentation.
- Reworked the PySide6 dashboard: status cards, category/status filters, actionable-only view, detail pane, project selection, bilingual main-window labels, indeterminate progress, technical diagnostics toggle.
- Extended the bounded scan protocol and report schema with project-root input and structured diagnostic fields, preserving strict allowlists and the existing Worker/Job/IPC cleanup semantics.
- Added synthetic demo screenshots/GIF and product-oriented English/Chinese READMEs.
- Added a quick positioning survey of six related diagnostics in `docs/positioning.md`.
- Preserved the v0.1.1 A+C TOCTOU policy; no security architecture dispute was reopened.

## Verification evidence

- Unit suite: `1854 passed, 4 skipped` (the four skips are explicit opt-in Windows integration tests).
- Ruff: `ruff check src tests build_support` passed; `ruff format --check src tests build_support` passed.
- PyInstaller 6.22.3 Windows x64 build: two EXEs plus `_internal`; 171 runtime files.
- Extracted final ZIP, launched the packaged GUI, ran a normal scan: `扫描完成，共 18 条诊断结果。`; close confirmed; zero leftover processes.
- Extracted final ZIP, launched the packaged GUI, requested cancellation: `扫描已取消`, `进程退出及资源清理已确认`, no leftover processes.
- Source-tree privacy check on a real scan report: no `sk-`, `ghp_`, Bearer-value, Authorization-assignment, API-key-assignment or token-assignment patterns were found.
- Package integrity: 689 files; internal SHA-256 list 688/688 match; license manifest 689/689 rows match; zero `0.1.1` strings in the manifest; ZIP root is `DevEnvDoctor/`.
- License materials: MIT, PySide6/Shiboken/Qt LGPL notices, CPython/OpenSSL, Pydantic/pydantic-core, PyInstaller and corresponding-source archive; new OpenSSL `-x64` DLL rows recorded in the manifest.

## Important limitations and honesty notes

- The current development session is elevated. The native integration suite deliberately refuses elevated contexts, and clean standard-user Windows guest validation was not performed. `STANDARD_USER` and `CLEAN_WINDOWS` remain `NOT_VERIFIED`, not passed.
- The v0.1.1 clean-guest validation is not reused as v0.2.0 validation.
- Diagnostic rule text is English; main-window labels are available in Chinese and English.
- MCP checks are static; they do not start servers, execute configured commands, or verify remote connectivity.
- Codex project configuration is loaded only for trusted projects; trust state is not verified.
- Tool-specific credential-bearing config files such as `.npmrc` or `.gitconfig` are intentionally not read; configuration diagnostics cover the Codex/Claude/MCP scope documented in the README.
- `docs/acceptance/` remains an untracked archive evidence directory and was preserved, not committed.
- No GitHub push, v0.2.0 tag, or GitHub Release was created. The owner must approve publication.

## Deliverable paths

- Source repository: `D:\Projects\DevEnvDoctor-v0.2.0`
- Release candidate directory: `D:\Projects\DevEnvDoctor-v0.2.0-release-20261224`
- Package, source archive and checksums: see paths above.
- Screenshots: `docs/screenshots/dashboard-en.png`, `mcp-details-en.png`, `dashboard-zh.png`, `mcp-details-zh.png`, `demo.gif`.
- Release notes: `docs/release-0.2.0.md`.
- License/third-party notices: `build_support/release_docs/` and the staged package's `licenses/`, `THIRD_PARTY_NOTICES.txt`, `SOURCE_CODE.txt`, `LICENSE_MANIFEST.csv`.
