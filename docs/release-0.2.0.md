# DevEnv Doctor v0.2.0 — release candidate

## Highlights

- **New product focus:** AI Coding Environment Doctor for Windows.
- **AI coding tool checks:** Codex CLI, Claude Code CLI, npx, uv and uvx added to the existing Python, Git, Node.js and npm checks.
- **MCP configuration diagnostics:** static checks for Codex and Claude Code user/project/local scopes, including syntax, structure, transport fields, local paths, virtual-environment interpreters, environment-variable references, duplicates, conflicts, and disabled servers.
- **Deterministic explanations:** every finding carries evidence, possible causes, impact, repair steps, confidence, and (where applicable) an allowlisted official documentation URL.
- **Product UI:** redesigned dashboard, category/status filters, actionable-only view, project selection, detail pane, and Chinese/English UI labels.
- **Privacy preserved:** no MCP execution, no network checks, no credential values, no automatic repair, no telemetry.

## Assets

- `DevEnvDoctor-v0.2.0-windows-x64.zip` — portable onedir package.
- `DevEnvDoctor-v0.2.0-third-party-sources.zip` — companion corresponding-source materials; the third-party runtime versions are unchanged from v0.1.1 and the archive content is the same corresponding-source payload.
- `SHA256SUMS.txt` — SHA-256 hashes for release assets.

Runtime dependencies are unchanged from v0.1.1. The package still requires the official Microsoft Visual C++ v14 Redistributable (x64) on a clean Windows installation. Windows 11 x64 is the validated platform; Windows 10 is not declared supported.

## Validation status

- Unit tests, GUI smoke tests, Ruff checks, and the Windows x64 PyInstaller build were executed for this candidate. Final unit run: 1854 passed, 4 skipped.
- The extracted `DevEnvDoctor-v0.2.0-windows-x64.zip` was smoke-tested on the host: normal scan completed with 18 diagnostics; cancellation showed the cancelled state and confirmed cleanup; close succeeded; no DevEnvDoctor or Worker processes remained. These are host checks in an elevated session, not clean standard-user validation.
- The current build session was elevated, so the native integration suite (which deliberately refuses elevated contexts) and clean standard-user Windows guest validation were **not** completed. These are recorded as `NOT_VERIFIED`, not as passed.
- v0.1.1's accepted A+C TOCTOU residual-risk policy is unchanged. This is not an atomic-launch guarantee or protection against malicious same-user, administrator, or kernel attackers.

## Known limitations

- Diagnostic rule text is English; main-window labels are Chinese/English.
- MCP checks are static; they do not start servers or test remote connectivity.
- Codex project config is effective only for trusted projects; trust status is not verified.
- Command/environment findings can differ from the environment used by the AI client; uncertain findings are marked suspected.
- Shutdown/cleanup behavior remains gated by the existing Worker, Job, and IPC cleanup semantics.

## License

DevEnv Doctor is MIT-licensed. Third-party notices, license texts, the per-file manifest, replacement/relinking instructions, and corresponding-source materials are included with the release package. Qt/PySide6/Shiboken 6.12.0 are used under LGPLv3; do not restrict modification or reverse engineering of those libraries.

The v0.2.0 Git tag and GitHub Release are not created until the project owner approves publication.
