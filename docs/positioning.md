# Positioning against related diagnostics

Quick survey (2026-12-24) of built-in and open-source diagnostics that overlap with DevEnv Doctor. This is a development decision note, not a competitive report.

| Tool | What it does well | Gap for this product |
| --- | --- | --- |
| [Claude Code `claude doctor` / `/doctor` and `/mcp`](https://code.claude.com/docs/en/debug-your-config) | Official Claude Code setup check, invalid settings, MCP connection/approval status, live session diagnostics | Claude-only; needs Claude Code/session state; not a cross-client Windows environment (Python/Node/npm/npx/Git/uv/PATH) doctor; not a no-execution static MCP config linter |
| [Codex `codex mcp list` / `/mcp`](https://developers.openai.com/codex/mcp) | Official Codex MCP management and active-server inspection | Codex-only; live CLI/session path; does not cover Claude config, npx/uv/Python/Node/Git/PATH or deterministic repair guidance |
| [MCP Inspector](https://modelcontextprotocol.io/docs/draft/tools/inspector/configuration) | Interactive MCP protocol debugging, launching/inspecting servers | Not a read-only local config health check; requires specifying/launching a server; not a Windows developer-environment doctor |
| [MCP-Scan](https://github.com/invariantlabs-ai/mcp-scan) | Security scanning for tool poisoning, rug pulls, shadowing; connects to servers and analyzes tool descriptions | Security-focused; starts/contacts servers; analysis uses an external Guardrails API per its announcement; not offline static path/venv/dependency/config diagnosis |
| [mcp-lint](https://github.com/robert19001-cmyk/mcp-lint) | Linter for MCP tool schemas across multiple clients, with preflight/recovery scoring | Schema-focused; not a Codex/Claude config-location, command/cwd/venv/PATH or Windows environment check |
| [mcp-config-guard](https://pypi.org/project/mcp-config-guard/) | Security linter for MCP configuration and agent rules | Security/agent-rule focus; not a cross-client local environment and dependency diagnosis with repair guidance |

## Intended differentiation

DevEnv Doctor is not a replacement for live MCP inspectors, provider setup commands, or security scanners. Its niche is:

- **Cross-client and local:** Codex and Claude Code MCP configs plus the Windows toolchain that those servers depend on.
- **Static and read-only:** no MCP Server start, no configured-command execution, no npx/uvx install, no remote URL contact, no credential-value reads.
- **Environment-aware:** command/script/cwd paths, virtual-environment interpreters, PATH entries, and environment-variable presence alongside config syntax.
- **Explainable:** deterministic evidence, possible causes, impact, repair steps, confidence, and official documentation links.
- **Low-friction:** portable Windows GUI, explicit project-folder selection, no account or online service.

The quick survey did not find one tool that covers this combined Windows GUI + cross-client Codex/Claude + no-execution static MCP + toolchain/dependency + repair-guidance scope. That is the product thesis; it should be re-checked before public release.
