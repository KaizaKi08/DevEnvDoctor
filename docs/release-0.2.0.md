# DevEnv Doctor v0.2.0 — public beta (pre-release)

## Highlights

- **New product focus:** AI Coding Environment Doctor for Windows.
- **AI coding tool checks:** Codex CLI, Claude Code CLI, npx, uv and uvx added to the existing Python, Git, Node.js and npm checks.
- **MCP configuration diagnostics:** static checks for Codex and Claude Code user/project/local scopes, including syntax, structure, transport fields, local paths, virtual-environment interpreters, environment-variable references, duplicates, conflicts, and disabled servers.
- **Deterministic explanations:** every finding carries evidence, possible causes, impact, repair steps, confidence, and (where applicable) an allowlisted official documentation URL.
- **Product UI:** redesigned dashboard, category/status filters, actionable-only view, project selection, detail pane, and Chinese/English UI labels.
- **Privacy preserved:** no MCP execution, no network checks, no credential values, no automatic repair, no telemetry.

## Assets

- `DevEnvDoctor-v0.2.0-windows-x64.zip` — portable onedir package.
- `DevEnvDoctor-v0.2.0-third-party-sources.zip` — companion corresponding-source materials; it retains the v0.1.1 source payload for the unchanged runtime components and adds the official OpenSSL 3.0.18 source for the OpenSSL runtime DLLs.
- `SHA256SUMS.txt` — SHA-256 hashes for release assets.

Runtime dependencies are unchanged from v0.1.1. The package still requires the official Microsoft Visual C++ v14 Redistributable (x64) on a clean Windows installation. Windows 11 x64 is the supported platform; v0.2.0 clean Windows guest validation is not complete; Windows 10 is not declared supported.

## Validation status

- Unit tests, GUI smoke tests, Ruff checks, and the Windows x64 PyInstaller build were executed: 1854 passed, 4 skipped; Ruff checks passed.
- Native Windows IPC/Job integration tests were run under a medium-integrity, filtered administrator token (TokenElevation=0, administrator SID deny-only): 14 passed. This is not a true standard-user account.
- The extracted final package was run under the same filtered token: normal scan completed with 19 diagnostics; cancellation showed the cancelled state and confirmed cleanup; the application exited; no DevEnvDoctor or Worker process remained.
- True standard-user validation and clean Windows guest validation were **not** completed for v0.2.0. They remain `NOT_VERIFIED` and are not represented as passed. This release is therefore published as a GitHub Pre-release, not the Latest stable release.
- Targeted MCP, project-path, IPC, privacy, and UNC no-network validation passed under the filtered token. The UNC check made zero Python network calls; synthetic MCP command markers were not executed.
- The package's license/third-party materials include the official OpenSSL 3.0.18 source in the companion archive, a dedicated OpenSSL Apache-2.0 license text, updated per-file manifest rows, and an OpenSSL embedded-component row.
- v0.1.1's accepted A+C TOCTOU residual-risk policy is unchanged. This is not an atomic-launch guarantee or protection against malicious same-user, administrator, or kernel attackers.

## Known limitations

- Diagnostic rule text is English; main-window labels are Chinese/English.
- MCP checks are static; they do not start servers or test remote connectivity.
- Codex project config is effective only for trusted projects; trust status is not verified.
- Command/environment findings can differ from the environment used by the AI client; uncertain findings are marked suspected.
- Shutdown/cleanup behavior remains gated by the existing Worker, Job, and IPC cleanup semantics.

## License

DevEnv Doctor is MIT-licensed. Third-party notices, license texts, the per-file manifest, replacement/relinking instructions, and corresponding-source materials are included with the release package. Qt/PySide6/Shiboken 6.12.0 are used under LGPLv3; do not restrict modification or reverse engineering of those libraries.

v0.2.0 is published as a GitHub Pre-release. Promotion to a Latest stable release remains dependent on true standard-user and clean Windows guest validation.
