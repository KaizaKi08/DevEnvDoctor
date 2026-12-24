# ruff: noqa: E501
"""Fixed evidence and documentation links for static MCP diagnostics.

Evidence strings are deliberately static. Dynamic details (server names,
scope, line numbers, missing paths) live in the reviewed text fields and are
redacted by the normal report boundary.
"""

MCP_DOCS_CODEX_MCP = "https://developers.openai.com/codex/mcp"
MCP_DOCS_CODEX_CONFIG = "https://developers.openai.com/codex/config-reference"
MCP_DOCS_CLAUDE_MCP = "https://code.claude.com/docs/en/mcp"
MCP_DOCS_CLAUDE_SETTINGS = "https://code.claude.com/docs/en/settings"
MCP_DOCS_CLAUDE_TROUBLESHOOTING = "https://code.claude.com/docs/en/troubleshooting"
MCP_DOCS_TRANSPORTS = "https://modelcontextprotocol.io/specification/2025-06-18/basic/transports"
MCP_DOCS_PYTHON_VENV = "https://docs.python.org/3/library/venv.html"

MCP_DOCS_URLS = frozenset(
    {
        MCP_DOCS_CODEX_MCP,
        MCP_DOCS_CODEX_CONFIG,
        MCP_DOCS_CLAUDE_MCP,
        MCP_DOCS_CLAUDE_SETTINGS,
        MCP_DOCS_CLAUDE_TROUBLESHOOTING,
        MCP_DOCS_TRANSPORTS,
        MCP_DOCS_PYTHON_VENV,
    }
)

MCP_RULE_EVIDENCE = {
    "MCP_SCAN_ERROR": "The static MCP configuration scan could not be completed.",
    "MCP_CONFIG_PRESENT": "MCP configuration file was parsed with the reviewed allowlisted reader.",
    "MCP_CONFIG_MISSING": "No MCP configuration file was found at the checked scope.",
    "MCP_CONFIG_UNREADABLE": "The MCP configuration file could not be read safely.",
    "MCP_CONFIG_SYNTAX_ERROR": "The MCP configuration file could not be parsed.",
    "MCP_CONFIG_INVALID_STRUCTURE": "The MCP configuration structure did not match the supported schema.",
    "MCP_CONFIG_DUPLICATE_KEY": "The JSON configuration contains duplicate keys.",
    "MCP_NO_SERVERS": "The configuration file contains no MCP server entries.",
    "MCP_SERVER_OK": "No static MCP server configuration issue was found.",
    "MCP_SERVER_DISABLED": "The MCP server is disabled by configuration.",
    "MCP_SERVER_MISSING_REQUIRED": "A required MCP server field is missing.",
    "MCP_SERVER_CONFLICT": "The MCP server entry has conflicting transport fields.",
    "MCP_SERVER_INVALID_FIELD": "An MCP server field has an unsupported type or value.",
    "MCP_SERVER_UNSUPPORTED_TRANSPORT": "The MCP transport is not supported by this static checker.",
    "MCP_COMMAND_NOT_FOUND": "The configured command was not found in the current permitted PATH.",
    "MCP_COMMAND_PATH_MISSING": "The explicitly configured command path does not exist.",
    "MCP_COMMAND_PATH_UNSAFE": "The configured command path could not be checked safely.",
    "MCP_SCRIPT_PATH_MISSING": "An explicitly configured local script path does not exist.",
    "MCP_SCRIPT_PATH_UNVERIFIED": "An explicitly configured local script path could not be verified safely.",
    "MCP_CWD_MISSING": "The configured working directory does not exist.",
    "MCP_CWD_UNSAFE": "The configured working directory could not be checked safely.",
    "MCP_VENV_INVALID": "The configured Python interpreter appears to be in a virtual environment without pyvenv.cfg.",
    "MCP_ENV_VAR_MISSING": "A referenced environment variable is not set in the current process environment.",
    "MCP_REMOTE_STATIC_ONLY": "Remote MCP servers are checked for static URL syntax only; no network request was made.",
    "MCP_DUPLICATE_SERVER": "The same MCP server name is defined in more than one scope.",
    "MCP_CONFLICT_SERVER": "The same MCP server name has different definitions in different scopes.",
    "MCP_PROJECT_SCOPE_NOT_SELECTED": "No project directory was selected, so project-level MCP configuration was not checked.",
    "MCP_PROJECT_SCOPE_SELECTED": "The selected project directory was checked for project-level MCP configuration.",
    "CLAUDE_CODE_CONFIG_PRESENT": "The Claude Code user configuration file was found.",
    "CLAUDE_CODE_CONFIG_MISSING": "The Claude Code user configuration file was not found.",
    "CLAUDE_CODE_CONFIG_UNREADABLE": "The Claude Code user configuration file could not be read safely.",
    "CLAUDE_CODE_CONFIG_SYNTAX_ERROR": "The Claude Code user configuration file could not be parsed.",
    "CLAUDE_CODE_SETTINGS_PRESENT": "The Claude Code settings file was found.",
    "CLAUDE_CODE_SETTINGS_MISSING": "The Claude Code settings file was not found.",
    "CLAUDE_CODE_SETTINGS_INVALID": "The Claude Code settings file could not be parsed or did not match the expected structure.",
    "CLAUDE_CODE_SETTINGS_UNREADABLE": "The Claude Code settings file could not be read safely.",
}

MCP_RULE_IDS = frozenset(MCP_RULE_EVIDENCE)
