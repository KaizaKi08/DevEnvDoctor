# Security and privacy

DevEnv Doctor performs local, read-only diagnostics. Scans leave PATH, the registry, system settings, and user configuration files untouched. Scan data stays on the machine.

## Diagnostic inputs

- The GUI passes a bounded PATH snapshot to the Worker through the scan protocol. The snapshot is used for discovery. The Worker and tool processes receive separate allowlisted environments. Raw PATH and tool output are excluded from diagnostic messages.
- Directory and executable checks require a verified local fixed volume before querying path metadata. UNC paths, mapped drives, SUBST drives, removable volumes, and reparse points are excluded.
- Python, Git, Node.js, npx, uv and uvx version checks use fixed arguments and absolute paths that pass the executable trust checks. Processes are started with `shell=False`, explicit environments, a five-second timeout, and bounded stdout and stderr retention. The application requests termination on timeouts and output overflow and bounds cleanup waits.
- npm, Codex CLI, Claude Code CLI and other batch/launcher candidates are discovery-only when version execution is not permitted. Discovery is intentionally separate from version verification.
- The plan for v0.2.0 adds a second bounded input: the project folder explicitly selected by the user. It is passed through the existing START message as a validated local drive-absolute path. The Worker validates it again and reads only the exact project files `.codex/config.toml`, `.mcp.json`, `.claude/settings.json`, and `.claude/settings.local.json`. No recursive project scan is performed.

## MCP configuration handling

- The application reads only Codex `~/.codex/config.toml` (plus the selected project's `.codex/config.toml`), Claude Code `~/.claude.json` (plus the selected project's `.mcp.json`, `.claude/settings.json`, and `.claude/settings.local.json`), and the documented settings files.
- It does not read Codex/Claude authentication files, token caches, chat history, project history, browser data, or account state. From `~/.claude.json`, only allowlisted MCP keys at the top level and in the selected project's entry are extracted; other keys are not used.
- Before parsing, paths are checked for local fixed-volume membership, unsafe components, reparse points, locked/unreadable state, and size limits. Configuration files are treated strictly as data.
- No configured command is executed. No MCP Server is started. `npx`/`uvx` package installation or download is not performed. No remote URL is contacted.
- MCP diagnostics extract a bounded set of allowlisted fields: server names, transport type, command/URL presence, command/script/cwd/interpreter paths, environment-variable names, and documented timeout/approval/disabled fields. Raw `env` values, HTTP header values, bearer tokens, keys, and arbitrary unknown fields are not passed to the GUI, IPC, logs, or reports.
- Environment-variable checks test name presence only. Values are never read or shown.
- Remote MCP servers are checked for URL scheme/host syntax only. Remote connectivity, authentication, and tool discovery are not verified.
- Diagnostic evidence strings are static per rule. Dynamic details are bounded and pass through the shared redaction boundary; paths are redacted before display/export.

## Display and export

- The GUI and report renderers use shared redaction rules for known secret patterns, machine names, and personal paths. Output uses an explicit field allowlist and fixed error summaries. Rule-based redaction has limited coverage of arbitrary secrets.
- New v0.2.0 diagnostic fields (`category`, `certainty`, `possible_causes`, `impact`, `repair_steps`, `docs_url`, `install_location`) are validated and bounded across the report and IPC boundaries. Documentation links are restricted to an official allowlist.
- HTML renders diagnostic text with escaping and uses fixed local styling. The renderer excludes scripts and remote resources.
- JSON and HTML file export remains disabled by default. The GUI, handlers, and file writer enforce the privacy gate independently. The writer serializes final replacement with approval revocation and checks permission again before committing the file.

## Security evidence

Executable trust checks provide a local path and writability safeguard. Full Windows ACL proof remains incomplete, and replacement between a path check and launch remains a separate unresolved risk. The Worker lifecycle uses a Windows Job and supervised IPC. The accepted A+C residual-risk policy from v0.1.1 is unchanged; no protected-handle B architecture is implemented. The application does not claim resistance to malicious same-user, administrator, or kernel attackers.

v0.2.0 was built in an elevated development session. Native IPC/Job integration tests and packaged scan/cancel/exit checks were run under a filtered administrator token (TokenElevation=0, administrator SID deny-only); 14 native integration tests passed. True standard-user and clean Windows guest validation have not been completed and are not claimed as passed. This is a GitHub Pre-release, not the Latest stable release.
