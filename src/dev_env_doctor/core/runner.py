# ruff: noqa: E501
"""Read-only orchestration for one developer-environment scan."""

import re

from dev_env_doctor.collectors.commands import (
    CommandProbeResult,
    ProbeStatus,
    probe_tool,
    validate_probe_result,
)
from dev_env_doctor.collectors.config_files import CodexConfigState, inspect_codex_config
from dev_env_doctor.collectors.environment import inspect_path_value, inspect_process_path
from dev_env_doctor.collectors.mcp_config import inspect_mcp_configs
from dev_env_doctor.core.models import (
    Certainty,
    DiagnosticCategory,
    DiagnosticResult,
    ProcessCleanupStatus,
    ScanReport,
    Severity,
)
from dev_env_doctor.core.rules.config_rules import codex_config_diagnostic
from dev_env_doctor.core.scan_control import ScanCleanupUnconfirmedError
from dev_env_doctor.privacy.redaction import redact_text

_TOOLS = ("python", "git", "node", "npm", "npx", "codex", "claude", "uv", "uvx")
_DISPLAY_NAMES = {
    "python": "Python",
    "git": "Git",
    "node": "Node.js",
    "npm": "npm",
    "npx": "npx",
    "codex": "Codex CLI (local command-line tool)",
    "claude": "Claude Code CLI",
    "uv": "uv",
    "uvx": "uvx",
}
_AI_TOOL_IDS = frozenset({"codex", "claude"})
_PATH_RULE_IDS = frozenset(
    {
        "PATH_EMPTY",
        "PATH_EMPTY_ENTRY",
        "PATH_DUPLICATE_ENTRY",
        "PATH_MISSING_ENTRY",
        "PATH_RELATIVE_ENTRY",
        "PATH_ENTRY_UNKNOWN",
    }
)
_VERSION_PATTERNS = {
    "python": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
    "git": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.windows\.[0-9]+)?"),
    "node": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
    "npm": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
    "npx": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
    "claude": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
    "uv": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
    "uvx": re.compile(r"[0-9]+\.[0-9]+\.[0-9]+"),
}
_MAX_PUBLIC_VERSION_LENGTH = 160


def _diagnostic(
    rule_id: str,
    title: str,
    severity: Severity,
    summary: str,
    *,
    status: str,
    evidence: list[str] | None = None,
    suggestion: str = "",
    category: DiagnosticCategory = DiagnosticCategory.ENVIRONMENT,
    certainty: Certainty = Certainty.CONFIRMED,
    possible_causes: list[str] | None = None,
    impact: str = "",
    repair_steps: list[str] | None = None,
    docs_url: str = "",
    install_location: str = "",
) -> DiagnosticResult:
    return DiagnosticResult(
        rule_id=rule_id,
        title=title,
        severity=severity,
        summary=summary,
        evidence=evidence or [],
        suggestion=suggestion,
        status=status,
        category=category,
        certainty=certainty,
        possible_causes=possible_causes or [],
        impact=impact,
        repair_steps=repair_steps or ([suggestion] if suggestion else []),
        docs_url=docs_url,
        install_location=install_location,
    )


def _unverified_command(tool: str, executable: str | None = None) -> DiagnosticResult:
    display_name = _DISPLAY_NAMES.get(tool, tool)
    summary = "The executable was found, but its version was not verified."
    suggestion = "Review the tool locally if version verification is required."
    if tool == "codex":
        summary = "The local Codex CLI was found, but its version was not verified."
        suggestion = "This scan does not inspect ChatGPT web, accounts, or login status."
    elif tool == "claude":
        summary = "The local Claude Code CLI was found, but its version was not verified."
        suggestion = "This scan does not inspect Anthropic accounts or login status."
    return _diagnostic(
        "COMMAND_VERSION_UNVERIFIED",
        f"{display_name} version not verified",
        Severity.INFO,
        summary,
        status="skipped",
        suggestion=suggestion,
        category=DiagnosticCategory.AI_TOOLS
        if tool in _AI_TOOL_IDS
        else DiagnosticCategory.ENVIRONMENT,
        certainty=Certainty.UNVERIFIED,
        possible_causes=[
            "The executable is outside the trusted installation locations.",
            "The executable is a batch launcher or does not return a recognized version.",
        ],
        impact="The tool was discovered, but this scan cannot confirm its version or safe execution.",
        repair_steps=[
            "Install the tool under an approved system location, or verify its version manually."
        ],
        install_location=redact_text(executable) if isinstance(executable, str) else "",
    )


def _map_probe_result(tool: str, result: CommandProbeResult) -> DiagnosticResult:
    status = result.status
    display_name = _DISPLAY_NAMES.get(tool, tool)
    category = (
        DiagnosticCategory.AI_TOOLS if tool in _AI_TOOL_IDS else DiagnosticCategory.ENVIRONMENT
    )
    if status is ProbeStatus.VERIFIED:
        version = result.version
        pattern = _VERSION_PATTERNS.get(tool)
        if (
            isinstance(version, str)
            and len(version) <= _MAX_PUBLIC_VERSION_LENGTH
            and pattern is not None
            and pattern.fullmatch(version)
        ):
            return _diagnostic(
                "COMMAND_VERSION",
                f"{display_name} version",
                Severity.INFO,
                "The tool version was verified.",
                status="passed",
                evidence=[f"Verified version: {version}"],
                category=category,
                impact="The tool is available for commands that require this version.",
                install_location=redact_text(result.executable)
                if isinstance(result.executable, str)
                else "",
            )
        return _unverified_command(tool, result.executable)

    if status is ProbeStatus.MISSING:
        if tool == "codex":
            return _diagnostic(
                "COMMAND_NOT_FOUND",
                f"{display_name} not found in permitted locations",
                Severity.WARNING,
                "The local Codex CLI was not found in the permitted locations. "
                "This result does not indicate whether Codex in ChatGPT web is available.",
                status="found",
                suggestion="This scan does not inspect ChatGPT web, accounts, or login status.",
                category=category,
                possible_causes=[
                    "Codex CLI is not installed, or its executable is outside the permitted discovery locations."
                ],
                impact="Local Codex CLI checks and MCP configuration tooling cannot rely on this command.",
                repair_steps=[
                    "Install Codex CLI or make it available from an approved local location, then rescan."
                ],
            )
        return _diagnostic(
            "COMMAND_NOT_FOUND",
            f"{display_name} not found in permitted locations",
            Severity.WARNING,
            "The executable was not found in the permitted search locations.",
            status="found",
            suggestion="Review the local tool installation and permitted search locations.",
            category=category,
            possible_causes=[
                "The tool is not installed, or its executable is not in a permitted PATH location."
            ],
            impact=f"Features and MCP servers that require {display_name} may not start.",
            repair_steps=[
                f"Install {display_name} or add its installation directory to PATH, then rescan."
            ],
        )

    if status is ProbeStatus.FOUND_UNVERIFIED:
        return _unverified_command(tool, result.executable)

    failures = {
        ProbeStatus.NONZERO_EXIT: (
            "COMMAND_NONZERO_EXIT",
            f"{display_name} version check failed",
            Severity.WARNING,
        ),
        ProbeStatus.TIMEOUT: (
            "COMMAND_TIMEOUT",
            f"{display_name} version check timed out",
            Severity.WARNING,
        ),
        ProbeStatus.ERROR: (
            "COMMAND_PROBE_ERROR",
            f"{display_name} probe failed",
            Severity.ERROR,
        ),
    }
    try:
        rule_id, title, severity = failures[status]
    except (KeyError, TypeError) as exc:
        raise ValueError("Command collector returned an unsupported probe status") from exc
    return _diagnostic(
        rule_id,
        title,
        severity,
        "The tool could not be verified during this check.",
        status="error",
        suggestion="Retry the check later or inspect the tool locally.",
        category=category,
        possible_causes=["The version command failed, timed out, or returned an unexpected error."],
        impact="Version verification is unavailable; the tool may still work locally.",
        repair_steps=[
            "Retry the scan; if the problem persists, run the tool locally and check its installation."
        ],
        install_location=redact_text(result.executable)
        if isinstance(result.executable, str)
        else "",
    )


def _probe_exception(tool: str) -> DiagnosticResult:
    display_name = _DISPLAY_NAMES.get(tool, tool)
    return _diagnostic(
        "COMMAND_PROBE_EXCEPTION",
        f"{display_name} probe failed",
        Severity.ERROR,
        "The tool probe could not be completed.",
        status="error",
        suggestion="Retry the check later.",
        category=DiagnosticCategory.AI_TOOLS
        if tool in _AI_TOOL_IDS
        else DiagnosticCategory.ENVIRONMENT,
        possible_causes=["The tool probe raised an unexpected error before a result was produced."],
        impact="This tool could not be assessed in the current scan.",
        repair_steps=["Retry the scan; if the problem persists, inspect the tool locally."],
    )


_PATH_CAUSES = {
    "PATH_EMPTY": ["The process PATH is empty."],
    "PATH_EMPTY_ENTRY": ["PATH contains an empty entry."],
    "PATH_DUPLICATE_ENTRY": ["PATH contains equivalent duplicate entries."],
    "PATH_MISSING_ENTRY": ["A PATH directory does not exist or is unavailable."],
    "PATH_RELATIVE_ENTRY": [
        "PATH contains a relative entry whose meaning depends on the working directory."
    ],
    "PATH_ENTRY_UNKNOWN": [
        "A PATH entry could not be verified safely (for example, a remote or reparse-point path)."
    ],
}


def _sanitize_path_diagnostic(item: DiagnosticResult) -> DiagnosticResult:
    if not isinstance(item, DiagnosticResult) or item.rule_id not in _PATH_RULE_IDS:
        raise ValueError("PATH collector returned an unsupported diagnostic")

    repair = redact_text(item.suggestion)
    return DiagnosticResult(
        rule_id=item.rule_id,
        title=redact_text(item.title),
        severity=item.severity,
        summary=redact_text(item.summary),
        evidence=[redact_text(value) for value in item.evidence if isinstance(value, str)],
        suggestion=repair,
        status=item.status,
        category=DiagnosticCategory.ENVIRONMENT,
        certainty=Certainty.UNVERIFIED
        if item.status == "skipped" or item.rule_id == "PATH_ENTRY_UNKNOWN"
        else Certainty.CONFIRMED,
        possible_causes=_PATH_CAUSES.get(
            item.rule_id, ["A PATH entry did not pass the static check."]
        ),
        impact="Commands may not resolve to the expected tool or may run from an unexpected directory.",
        repair_steps=[repair] if repair else [],
    )


def _mcp_scan_error() -> DiagnosticResult:
    return _diagnostic(
        "MCP_SCAN_ERROR",
        "MCP configuration scan failed",
        "The static MCP configuration scan could not be completed.",
        status="error",
        suggestion="Retry the scan; if the problem persists, inspect the configuration locally.",
        category=DiagnosticCategory.MCP,
        possible_causes=["The MCP configuration collector could not complete its static checks."],
        impact="MCP configuration diagnostics are incomplete.",
        repair_steps=[
            "Retry the scan; if the problem persists, inspect the configuration locally."
        ],
        docs_url="https://modelcontextprotocol.io/specification/2025-06-18/basic/transports",
    )


def _path_scan_error() -> DiagnosticResult:
    return _diagnostic(
        "PATH_SCAN_ERROR",
        "PATH check failed",
        Severity.ERROR,
        "The current process PATH could not be checked.",
        status="error",
        suggestion="Review the process environment locally and retry the check.",
        category=DiagnosticCategory.ENVIRONMENT,
        possible_causes=["The process PATH could not be read or inspected safely."],
        impact="Tool discovery and PATH diagnostics may be incomplete.",
        repair_steps=[
            "Retry the scan; if the problem persists, inspect the PATH in a local shell."
        ],
    )


def run_scan(*, path_snapshot: str | None = None, project_root: str | None = None) -> ScanReport:
    """Probe the fixed tool list and inspect the supplied diagnostic PATH.

    Ordinary tool failures are recorded independently. Unconfirmed process
    cleanup aborts the scan before further probes, PATH checks or a report.
    A PATH collector failure becomes an explicit error diagnostic. Failures
    while validating or constructing the final report are allowed to propagate.
    """
    diagnostics: list[DiagnosticResult] = []
    codex_cli_found = None

    for tool in _TOOLS:
        try:
            result = (
                probe_tool(tool)
                if path_snapshot is None
                else probe_tool(tool, path_snapshot=path_snapshot)
            )
        except ScanCleanupUnconfirmedError:
            raise
        except Exception:
            diagnostics.append(_probe_exception(tool))
        else:
            try:
                validate_probe_result(result)
            except (TypeError, ValueError):
                invalid_result = True
            else:
                invalid_result = False
            # Raise outside the validation handler, without chaining its error.
            # A contradictory result is not an isolated ordinary tool failure.
            if invalid_result or result.cleanup_status is ProcessCleanupStatus.UNCONFIRMED:
                raise ScanCleanupUnconfirmedError()
            diagnostics.append(_map_probe_result(tool, result))
            if tool == "codex":
                if result.status is ProbeStatus.FOUND_UNVERIFIED:
                    codex_cli_found = True
                elif result.status is ProbeStatus.MISSING:
                    codex_cli_found = False

    # Legacy START peers accept only the older diagnostic rule set.
    if path_snapshot is not None:
        try:
            config_state = inspect_codex_config()
        except Exception:
            config_state = CodexConfigState.UNVERIFIED
        diagnostics.append(codex_config_diagnostic(config_state, cli_found=codex_cli_found))
        try:
            diagnostics.extend(inspect_mcp_configs(project_root))
        except ScanCleanupUnconfirmedError:
            raise
        except Exception:
            diagnostics.append(_mcp_scan_error())

    try:
        path_diagnostics = (
            inspect_process_path()
            if path_snapshot is None
            else inspect_path_value(path_snapshot, parent_snapshot=True)
        )
        safe_path_diagnostics = [_sanitize_path_diagnostic(item) for item in path_diagnostics]
    except ScanCleanupUnconfirmedError:
        raise
    except Exception:
        diagnostics.append(_path_scan_error())
    else:
        diagnostics.extend(safe_path_diagnostics)

    # ScanReport owns the authoritative schema version and ScanMetadata defaults.
    return ScanReport(diagnostics=diagnostics)


def run_probe() -> ScanReport:
    """Run fixed command probes without PATH collection or a full scan."""
    diagnostics: list[DiagnosticResult] = []
    for tool in _TOOLS:
        try:
            result = probe_tool(tool)
        except ScanCleanupUnconfirmedError:
            raise
        except Exception:
            diagnostics.append(_probe_exception(tool))
        else:
            validate_probe_result(result)
            if result.cleanup_status is ProcessCleanupStatus.UNCONFIRMED:
                raise ScanCleanupUnconfirmedError()
            diagnostics.append(_map_probe_result(tool, result))
    return ScanReport(diagnostics=diagnostics)
