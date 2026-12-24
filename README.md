# DevEnv Doctor — AI Coding Environment Doctor

**Local, read-only diagnostics for Windows AI coding environments.** DevEnv Doctor helps you find out why Codex, Claude Code, MCP servers, Python, Node.js, npm, npx, uv, uvx, or Git are not working — without sending your configuration or credentials anywhere.

[Download v0.2.0](https://github.com/KaizaKi08/DevEnvDoctor/releases/tag/v0.2.0) · [中文](README.zh-CN.md) · [Installation](docs/installation.md) · [Security and privacy](docs/security.md) · [Changelog](CHANGELOG.md) · [Issues](https://github.com/KaizaKi08/DevEnvDoctor/issues)

> **v0.2.0 public beta (GitHub Pre-release).** This is not the Latest stable release. Native Windows IPC/Job integration tests passed under a filtered administrator token (not a true standard-user account), and the package passed filtered-token scan/cancel/exit checks. True standard-user and clean Windows guest validation remain **NOT_VERIFIED** for v0.2.0. MCP diagnostics are static only; remote connectivity is not tested; diagnostic rule text is mainly English; there is no automatic system repair; the accepted A+C TOCTOU residual-risk policy is unchanged.

![DevEnv Doctor dashboard](docs/screenshots/dashboard-en.png)

The dashboard shows actionable problems first, with normal, warning, error, and unconfirmed counts for three categories: developer environment, AI coding tools, and MCP configuration.

![MCP diagnosis detail](docs/screenshots/mcp-details-en.png)

Selecting a server shows the evidence, possible causes, impact, repair steps, redacted installation location, and official documentation. This view is filtered to MCP issues.

![Short UI demo](docs/screenshots/demo.gif)

Screenshots and the GIF use a synthetic demo configuration. No real user path, account, token, or API key is shown. See [docs/screenshots/README.md](docs/screenshots/README.md).

## What problems does it solve?

| Real problem | What DevEnv Doctor shows |
| --- | --- |
| A command works in one terminal but Codex/Claude Code cannot find it | Discovery in the permitted PATH, whether a version was safely verified, and whether the executable is trusted |
| An MCP server does not start after a config edit | JSON/TOML syntax, required fields, transport conflicts, missing command/script/cwd paths, broken virtual-environment interpreters, and unset environment-variable references |
| The same MCP server appears in several scopes | User, project, and local-scope definitions, with duplicate and conflicting definitions called out |
| A server is intentionally disabled but hard to find | Codex `enabled = false`, Claude Code `disabledMcpServers`, and `disabledMcpjsonServers` |
| A remote MCP URL fails | Static URL syntax checks only — no network request is made and connectivity is not claimed |
| “Is my setup broken?” without a wall of version numbers | Issue-oriented summary, filters, and a detail pane with evidence and repair steps |

## How it differs from related diagnostics

Claude Code's `/doctor` and `/mcp`, Codex's `codex mcp list` and `/mcp`, MCP Inspector, MCP-Scan, mcp-lint and mcp-config-guard each solve part of the problem: live session/server inspection, provider setup, protocol debugging, security scanning, or schema linting. DevEnv Doctor's niche is the **offline, cross-client Windows desktop** view: static Codex/Claude MCP checks plus the Python/Node/npm/npx/Git/uv environment they depend on, with deterministic repair guidance and no server launch, command execution, network call, or credential-value read.

A short, source-linked comparison is in [docs/positioning.md](docs/positioning.md).

## Supported tools and diagnostic scope

| Category | Tools / configuration | What is checked |
| --- | --- | --- |
| Developer environment | Python, Git, Node.js, npm, npx, uv, uvx | Discovery, permitted install location, safe version verification when trust checks pass, and PATH issues |
| AI coding tools | Codex CLI, Claude Code CLI | Discovery, location, safe version verification when available, and a clear “found but not verified” state |
| MCP configuration | Codex, Claude Code | User and project scopes, static structure and field types, local transport fields, remote URL syntax, command/script/cwd/interpreter paths, env-var references, disabled/duplicate/conflict detection |

**MCP scope locations checked**

- Codex user config: `~/.codex/config.toml`; project config: selected project's `.codex/config.toml` (Codex loads it only for trusted projects; trust is not verified).
- Claude Code user config: `~/.claude.json`; project config: selected project's `.mcp.json`; local scope: the selected project's entry in `~/.claude.json`.
- Claude Code settings: `~/.claude/settings.json`, selected project `.claude/settings.json`, and `.claude/settings.local.json` for approval/disabled fields.

Project-level configuration is only read after you explicitly select a project folder. The application does not recursively scan disks.

## Installation

1. Download the Windows x64 portable package from the [v0.2.0 pre-release](https://github.com/KaizaKi08/DevEnvDoctor/releases/tag/v0.2.0). The asset is `DevEnvDoctor-v0.2.0-windows-x64.zip`.
2. Extract the complete `DevEnvDoctor` folder to a local fixed drive and run `DevEnvDoctor.exe`. Keep the complete folder together. Do not launch `DevEnvDoctorWorker.exe` directly.
3. A clean Windows installation needs the official Microsoft Visual C++ v14 Redistributable (x64). Version 14.52.37025 was used for v0.1.1 validation. The application does not install it automatically.
4. No separate Python installation is required.

The v0.2.0 public beta uses the same runtime dependency versions as v0.1.1. The companion third-party source archive and license materials are included with the release package. The archive retains the v0.1.1 source payload and adds the official OpenSSL 3.0.18 source for the OpenSSL runtime DLLs. See [installation](docs/installation.md) and [security](docs/security.md) for details.

## Use it

1. Choose **Select project folder…** if you want project-level MCP checks; otherwise only user-level configuration is checked.
2. Choose **Run scan**. The scan runs in the background; the progress bar is indeterminate because no fake percentage is shown.
3. Filter by **category** and **status**, or tick **Actionable items only**.
4. Select a result to read the evidence, possible causes, impact, repair steps, and documentation.
5. Closing the window or choosing **Cancel** requests cancellation and waits for confirmed process/resource cleanup. If cleanup cannot be confirmed, further scans and automatic closing are blocked.

## Privacy and read-only design

- **No network diagnostics.** The application does not call an online model, telemetry service, or remote MCP server. Remote MCP entries are checked for URL syntax only.
- **No MCP execution.** It does not start MCP servers, run configured commands, execute `npx`/`uvx`, install packages, or modify configuration.
- **Allowlisted extraction.** Raw configuration is never passed to the GUI, IPC, logs, or reports. Only selected diagnostic fields are extracted, and report output uses an explicit field allowlist plus shared redaction rules.
- **Secrets stay out.** API keys, tokens, passwords, Authorization headers, cookies, and credential files are not read or displayed. Environment-variable checks test presence only; values are never read or shown.
- **Controlled file access.** Configuration files are read only from fixed local volumes after path-component, reparse-point, and size checks. UNC paths, symlinks/reparse points, and oversized files are refused or reported as unverified.
- **No automatic repair.** Repair steps are shown for you to perform; the application does not change PATH, the registry, permissions, or user configuration.

JSON/HTML export is still disabled by default. If enabled by a future build, it uses the same reviewed field/redaction boundary. See [docs/security.md](docs/security.md).

## Supported platforms and limitations

- Windows 11 x64 is the supported platform; v0.2.0 clean Windows guest validation is not complete. Windows 10 is not declared supported. Python 3.11+ is required to run from source.
- “Found” is not “verified runnable”: a batch launcher or an executable outside trusted roots may be discovered but not executed for a version query.
- MCP checks are static. A syntactically valid server, path, and environment do not prove that the server will start or that a remote service is reachable.
- Command enforcement inside Codex/Claude Code may use a different environment from the scanning process; command and environment findings are marked as suspected when that distinction matters.
- Codex project-level configuration is loaded only for trusted projects; the scan does not verify that trust state.
- Diagnostic rule text is currently English. The main window labels are available in Chinese and English.
- The v0.2.0 public beta has unit, build, host GUI, filtered-administrator-token native integration, and filtered-token packaged scan/cancel/exit evidence. True standard-user and clean Windows guest validation remain pending; `NOT_VERIFIED` is the correct claim for those, and this release is a GitHub Pre-release rather than the Latest stable release.
- The accepted A+C TOCTOU residual-risk policy from v0.1.1 remains unchanged. The application does not claim protection against malicious same-user, administrator, or kernel attackers.

## Run from source

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple .
.\.venv\Scripts\python.exe -m dev_env_doctor.main
```

Development checks:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider tests/unit
.\.venv\Scripts\python.exe -m ruff check src tests
```

## License and third-party materials

- DevEnv Doctor is licensed under the [MIT License](LICENSE).
- The Windows package includes third-party notices, license texts, a per-file license manifest, and corresponding-source instructions. Qt 6.12.0 / PySide6 6.12.0 / Shiboken 6.12.0 are used under LGPLv3; do not restrict modification or reverse engineering of those libraries.
- The companion third-party source archive contains the upstream source for the distributed LGPL components (Qt/PySide6/Shiboken), Mesa/LLVM, the pydantic-core crates, and the other recorded components, plus the official OpenSSL 3.0.18 source for the OpenSSL runtime DLLs. CPython 3.13.9 is documented through the official binary correspondence and its aggregate license/notices. Keep the archive available with the binary release.
- No new runtime dependency was added in v0.2.0.

## Feedback

Open an issue at [github.com/KaizaKi08/DevEnvDoctor/issues](https://github.com/KaizaKi08/DevEnvDoctor/issues). Please do not paste real configuration files, credentials, or full user paths into an issue; use synthetic examples.
