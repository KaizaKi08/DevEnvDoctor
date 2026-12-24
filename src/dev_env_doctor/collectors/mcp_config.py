# ruff: noqa: E501
"""Static, read-only diagnostics for Codex and Claude Code MCP configuration.

The collector reads a fixed set of configuration files. It never executes a
configured command, contacts a remote server, or returns raw configuration
values. Only reviewed MCP fields are extracted and transformed into fixed
diagnostic text.
"""

from __future__ import annotations

import json
import math
import ntpath
import os
import re
import stat
import tomllib
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from dev_env_doctor.collectors.environment import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    _is_local_fixed_drive,
    _lexical_directory,
    _local_directory_state,
    _lstat,
)
from dev_env_doctor.collectors.executable_lookup import find_local_executable
from dev_env_doctor.collectors.known_folders import user_profile_folder
from dev_env_doctor.core.models import Certainty, DiagnosticCategory, DiagnosticResult, Severity
from dev_env_doctor.core.rules.mcp_rules import (
    MCP_DOCS_CLAUDE_MCP,
    MCP_DOCS_CLAUDE_SETTINGS,
    MCP_DOCS_CODEX_CONFIG,
    MCP_DOCS_CODEX_MCP,
    MCP_DOCS_PYTHON_VENV,
    MCP_RULE_EVIDENCE,
)
from dev_env_doctor.privacy.redaction import redact_text

_MAX_CODEX_CONFIG_BYTES = 1024 * 1024
_MAX_CLAUDE_CONFIG_BYTES = 8 * 1024 * 1024
_MAX_MCP_JSON_BYTES = 1024 * 1024
_MAX_SETTINGS_BYTES = 1024 * 1024
_MAX_SERVER_NAME = 80
_MAX_SERVER_COUNT = 128
_MAX_ARGS = 256
_MAX_MISSING_ENV_REPORT = 6
_SCRIPT_SUFFIXES = (".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd")
_URL_SCHEMES = {"http", "https"}
_WS_SCHEMES = {"http", "https", "ws", "wss"}
_CODEX_APPROVAL_MODES = {"auto", "prompt", "approve"}
_CLAUDE_TYPES = {"stdio", "http", "streamable-http", "sse", "ws", "sdk"}
_CLAUDE_REMOTE_TYPES = {"http", "streamable-http", "sse", "ws"}
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


@dataclass(frozen=True)
class _Read:
    status: str
    text: str = ""
    line: int | None = None
    column: int | None = None
    detail: str = ""


@dataclass
class _Server:
    client: str
    scope: str
    name: str
    data: dict[str, Any]
    base_dir: str | None
    disabled_reason: str | None = None

    def signature(self) -> str:
        """A value-free identity used only for cross-scope conflict checks."""
        transport = self.data.get("type", "stdio" if "command" in self.data else "http")
        if transport == "streamable-http":
            transport = "http"
        if transport == "stdio":
            command = self.data.get("command")
            args = self.data.get("args")
            arg_text = ""
            if isinstance(args, (list, tuple)) and all(isinstance(item, str) for item in args):
                arg_text = "\x1f".join(args)
            return f"stdio\x1e{command}\x1e{arg_text}"
        url = self.data.get("url")
        return f"{transport}\x1e{url}"


def _s(value: object, limit: int = 80) -> str:
    """Return a bounded display fragment, never a raw configuration value."""
    if not isinstance(value, str):
        return "unknown"
    text = "".join(ch for ch in value if ch >= " " and ch != "\x7f").strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text or "unnamed"


def _is_nonempty_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_string_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _is_string_map(value: object) -> bool:
    return isinstance(value, dict) and all(
        isinstance(key, str) and isinstance(item, str) for key, item in value.items()
    )


def _parse_url(value: object, schemes: set[str] = _URL_SCHEMES) -> bool:
    if not isinstance(value, str) or len(value) > 2048 or any(ord(ch) < 32 for ch in value):
        return False
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return parsed.scheme.lower() in schemes and bool(parsed.netloc)


def _json_duplicate_hook(duplicates: list[str]):
    def hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                if len(duplicates) < 8:
                    duplicates.append(key)
            result[key] = value
        return result

    return hook


def _parse_json(text: str) -> tuple[object | None, list[str], str, int | None, int | None]:
    duplicates: list[str] = []
    try:
        parsed = json.loads(text, object_pairs_hook=_json_duplicate_hook(duplicates))
    except json.JSONDecodeError as error:
        return None, duplicates, "JSON syntax error", error.lineno, error.colno
    return parsed, duplicates, "", None, None


def _parse_toml(text: str) -> tuple[object | None, str, int | None, int | None]:
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        line = getattr(error, "lineno", None)
        column = getattr(error, "colno", None)
        return None, "TOML syntax error", line, column
    except Exception:
        return None, "TOML syntax error", None, None
    return parsed, "", None, None


def _local_file_state(path: str) -> str:
    """Return missing/present/unsafe/unreadable without reading file data."""
    if not isinstance(path, str) or not path or path != path.strip(" ") or '"' in path:
        return "unsafe"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return "unsafe"
    normalized = _lexical_directory(path)
    if normalized is None:
        return "unsafe"
    drive, _ = ntpath.splitdrive(normalized)
    if not _is_local_fixed_drive(drive):
        return "unsafe"
    parent = ntpath.dirname(normalized)
    try:
        _lstat(parent)
    except FileNotFoundError:
        return "missing"
    except PermissionError:
        return "unreadable"
    except OSError:
        return "unreadable"
    parent_state = _local_directory_state(parent)
    if parent_state is None:
        return "unsafe"
    if parent_state is False:
        return "missing"
    try:
        details = _lstat(normalized)
    except FileNotFoundError:
        return "missing"
    except PermissionError:
        return "unreadable"
    except OSError:
        return "unreadable"
    attributes = getattr(details, "st_file_attributes", None)
    if (
        not isinstance(attributes, int)
        or attributes & FILE_ATTRIBUTE_REPARSE_POINT
        or attributes & 0x40
        or not stat.S_ISREG(details.st_mode)
    ):
        return "unsafe"
    return "present"


def _read_utf8_file(path: str, max_bytes: int) -> _Read:
    try:
        state = _local_file_state(path)
        if state == "missing":
            return _Read("missing")
        if state == "unreadable":
            return _Read("unreadable")
        if state != "present":
            return _Read("unsafe")
        normalized = _lexical_directory(path)
        if normalized is None:
            return _Read("unsafe")
        details = _lstat(normalized)
        if details.st_size > max_bytes:
            return _Read("too_large", detail=f"File exceeds the {max_bytes} byte limit.")
        with open(normalized, "rb") as handle:
            data = handle.read(max_bytes + 1)
            fstat = os.fstat(handle.fileno())
            attributes = getattr(fstat, "st_file_attributes", 0)
            if (
                attributes & FILE_ATTRIBUTE_REPARSE_POINT
                or not stat.S_ISREG(fstat.st_mode)
                or len(data) > max_bytes
                or fstat.st_size > max_bytes
            ):
                return _Read("unsafe")
        if len(data) > max_bytes:
            return _Read("too_large", detail=f"File exceeds the {max_bytes} byte limit.")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            return _Read("syntax_error", detail="File is not valid UTF-8.")
        return _Read("ok", text=text)
    except PermissionError:
        return _Read("unreadable")
    except OSError:
        return _Read("unreadable")
    except Exception:
        return _Read("unsafe")


def _validate_directory(path: str) -> tuple[str, str]:
    """Return (ok|missing|unsafe, normalized path)."""
    if not isinstance(path, str) or not path or path != path.strip(" ") or '"' in path:
        return "unsafe", ""
    normalized = _lexical_directory(path)
    if normalized is None:
        return "unsafe", ""
    drive, _ = ntpath.splitdrive(normalized)
    if not _is_local_fixed_drive(drive):
        return "unsafe", ""
    try:
        details = _lstat(normalized)
    except FileNotFoundError:
        return "missing", ""
    except PermissionError:
        return "unsafe", ""
    except OSError:
        return "unsafe", ""
    attributes = getattr(details, "st_file_attributes", None)
    if not isinstance(attributes, int) or attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        return "unsafe", ""
    if not stat.S_ISDIR(details.st_mode):
        return "unsafe", ""
    state = _local_directory_state(normalized)
    if state is True:
        return "ok", normalized
    if state is False:
        return "missing", ""
    return "unsafe", ""


def _profile_directory() -> str | None:
    raw = user_profile_folder()
    if raw is None:
        return None
    normalized = _lexical_directory(raw)
    if normalized is None:
        return None
    drive, _ = ntpath.splitdrive(normalized)
    if not _is_local_fixed_drive(drive):
        return None
    if _local_directory_state(normalized) is not True:
        return None
    return normalized


def _path_identity(path: str) -> str:
    return ntpath.normcase(ntpath.normpath(path.replace("/", "\\")))


def _resolve_relative(value: str, base_dir: str | None) -> str | None:
    if ntpath.splitdrive(value)[0] or ntpath.isabs(value):
        return value
    if base_dir is None:
        return None
    if any(part == ".." for part in value.replace("/", "\\").split("\\")):
        return None
    return ntpath.normpath(ntpath.join(base_dir, value))


def _looks_like_path(value: str) -> bool:
    return (
        ntpath.splitdrive(value)[0] != "" or "/" in value or "\\" in value or value.startswith(".")
    )


def _looks_like_script(value: str) -> bool:
    if "://" in value or value.startswith("-"):
        return False
    return value.lower().endswith(_SCRIPT_SUFFIXES)


def _is_venv_python(path: str) -> bool:
    lower = path.lower().replace("/", "\\")
    return lower.endswith("\\scripts\\python.exe") or lower.endswith("\\scripts\\python3.exe")


def _env_refs(value: str) -> list[tuple[str, bool]]:
    """Return (name, has_default) for ${VAR} references; never return values."""
    return [(match.group(1), match.group(2) is not None) for match in _ENV_REF.finditer(value)]


def _collect_strings(value: object, *, depth: int = 0, limit: int = 128) -> list[str]:
    if depth > 6:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        result: list[str] = []
        for key, item in list(value.items())[:limit]:
            if isinstance(key, str):
                result.extend(_collect_strings(item, depth=depth + 1, limit=limit))
            if len(result) >= limit:
                break
        return result[:limit]
    if isinstance(value, list):
        result = []
        for item in value[:limit]:
            result.extend(_collect_strings(item, depth=depth + 1, limit=limit))
            if len(result) >= limit:
                break
        return result[:limit]
    return []


class _Builder:
    def __init__(self, project_root: str | None) -> None:
        self.diagnostics: list[DiagnosticResult] = []
        self.servers: list[_Server] = []
        self.project_root: str | None = project_root
        self.project_status = ""
        self.disabled_project_servers: set[str] = set()
        self.disabled_context_servers: set[str] = set()
        self.enabled_project_servers: set[str] = set()
        self.enable_all_project = False

    # ------------------------------------------------------------------ output
    def _add(
        self,
        rule_id: str,
        title: str,
        summary: str,
        *,
        severity: Severity,
        status: str,
        certainty: Certainty,
        causes: list[str] | None = None,
        impact: str = "",
        repair: list[str] | None = None,
        docs_url: str = "",
        category: DiagnosticCategory = DiagnosticCategory.MCP,
        install_location: str = "",
    ) -> None:
        steps = repair or []
        self.diagnostics.append(
            DiagnosticResult(
                rule_id=rule_id,
                title=title,
                severity=severity,
                summary=summary,
                evidence=[MCP_RULE_EVIDENCE[rule_id]],
                suggestion=" ".join(steps),
                status=status,
                category=category,
                certainty=certainty,
                possible_causes=causes or [],
                impact=impact,
                repair_steps=steps,
                docs_url=docs_url,
                install_location=install_location,
            )
        )

    def _config_read_failure(
        self,
        read: _Read,
        *,
        client: str,
        scope: str,
        title_prefix: str,
        docs: str,
        category: DiagnosticCategory,
        syntax_rule: str = "MCP_CONFIG_SYNTAX_ERROR",
    ) -> None:
        if read.status == "missing":
            self._add(
                "MCP_CONFIG_MISSING",
                f"{client} {scope} MCP config not found",
                "No MCP configuration file was found at the documented location.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=["The file has not been created or was moved."],
                impact="This scope contributes no MCP servers.",
                repair=["Create the configuration file or select the intended project directory."],
                docs_url=docs,
                category=category,
            )
        elif read.status == "too_large":
            self._add(
                "MCP_CONFIG_UNREADABLE",
                f"{client} {scope} MCP config exceeds the size limit",
                "The file is larger than the reviewed size limit and was not parsed.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The file is larger than the size limit for static MCP inspection."],
                impact="MCP servers in this file were not checked.",
                repair=["Use a smaller configuration or review the file manually."],
                docs_url=docs,
                category=category,
            )
        elif read.status == "safe" or read.status == "unsafe":
            self._add(
                "MCP_CONFIG_UNREADABLE",
                f"{client} {scope} MCP config could not be checked safely",
                "The path uses an unsupported location or could not be inspected safely.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=[
                    "The path may use a reparse point, a remote location, or another unsupported construct."
                ],
                impact="MCP servers in this file were not checked.",
                repair=["Use a local fixed-volume regular file and retry the scan."],
                docs_url=docs,
                category=category,
            )
        elif read.status == "unreadable":
            self._add(
                "MCP_CONFIG_UNREADABLE",
                f"{client} {scope} MCP config is not readable",
                "The file could not be read with the current account or is locked.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["Access was denied or the file was locked."],
                impact="MCP servers in this file were not checked.",
                repair=["Check access to the file, close programs that lock it, and retry."],
                docs_url=docs,
                category=category,
            )
        elif read.status == "syntax_error":
            self._add(
                syntax_rule,
                f"{client} {scope} MCP config syntax error",
                read.detail or "The file could not be parsed.",
                severity=Severity.ERROR,
                status="error",
                certainty=Certainty.CONFIRMED,
                causes=["The file contains invalid syntax or is not valid UTF-8."],
                impact="The client may ignore the file or fail to load MCP servers.",
                repair=["Fix the reported syntax problem and rescan."],
                docs_url=docs,
                category=category,
            )
        else:
            self._add(
                "MCP_CONFIG_UNREADABLE",
                f"{client} {scope} MCP config could not be checked",
                "The file could not be read safely.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The file could not be read safely."],
                impact="MCP servers in this file were not checked.",
                repair=["Verify the file locally and retry the scan."],
                docs_url=docs,
                category=category,
            )

    def _syntax_error(
        self,
        client: str,
        scope: str,
        *,
        line: int | None,
        column: int | None,
        kind: str,
        docs: str,
        category: DiagnosticCategory = DiagnosticCategory.MCP,
        rule_id: str = "MCP_CONFIG_SYNTAX_ERROR",
    ) -> None:
        where = ""
        if line is not None:
            where = f" at line {line}" + (f", column {column}" if column is not None else "")
        self._add(
            rule_id,
            f"{client} {scope} {kind} syntax error",
            f"The file could not be parsed{where}.",
            severity=Severity.ERROR,
            status="error",
            certainty=Certainty.CONFIRMED,
            causes=[f"The file is not valid {kind}."],
            impact="The client may ignore the file or fail to load MCP servers.",
            repair=[f"Fix the {kind} syntax at the reported location and rescan."],
            docs_url=docs,
            category=category,
        )

    def _structure_error(
        self,
        client: str,
        scope: str,
        detail: str,
        *,
        docs: str,
        category: DiagnosticCategory = DiagnosticCategory.MCP,
        rule_id: str = "MCP_CONFIG_INVALID_STRUCTURE",
    ) -> None:
        self._add(
            rule_id,
            f"{client} {scope} MCP config structure error",
            detail,
            severity=Severity.ERROR,
            status="error",
            certainty=Certainty.CONFIRMED,
            causes=["The configuration does not match the documented MCP structure."],
            impact="The client may ignore the MCP section or fail to load servers.",
            repair=["Correct the documented MCP field names and container types, then rescan."],
            docs_url=docs,
            category=category,
        )

    def _duplicate_keys(self, count: int, *, client: str, docs: str) -> None:
        if count <= 0:
            return
        self._add(
            "MCP_CONFIG_DUPLICATE_KEY",
            f"{client} JSON config has duplicate keys",
            f"{count} duplicate key occurrence(s) were found; the last value wins.",
            severity=Severity.WARNING,
            status="found",
            certainty=Certainty.CONFIRMED,
            causes=["The JSON file defines the same key more than once."],
            impact="One of the definitions is silently ignored by the JSON parser.",
            repair=["Remove the duplicate key and keep the intended value."],
            docs_url=docs,
        )

    # ------------------------------------------------------------------- run
    def run(self) -> list[DiagnosticResult]:
        self._set_project(self.project_root)
        profile = _profile_directory()
        self._claude_settings(profile)
        self._claude_user_config(profile)
        self._codex_user_config(profile)
        if self.project_root is not None:
            self._codex_project_config()
            self._claude_project_config()
        self._cross_scope_duplicates()
        self._evaluate_servers()
        return self.diagnostics

    def _set_project(self, project_root: str | None) -> None:
        if project_root is None:
            self._add(
                "MCP_PROJECT_SCOPE_NOT_SELECTED",
                "Project-level MCP config was not checked",
                "No project directory was selected. Only user-level configuration was checked; no disk-wide project scan was performed.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=["Project-level checks require an explicit directory selection."],
                impact="Project-level Codex and Claude MCP configuration is outside this scan.",
                repair=[
                    "Select a project directory in the GUI before scanning to check project-level files."
                ],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )
            return
        state, normalized = _validate_directory(project_root)
        if state == "ok":
            self.project_root = normalized
            self._add(
                "MCP_PROJECT_SCOPE_SELECTED",
                "Project-level MCP config was checked",
                "The selected project directory was checked for exact project-level Codex and Claude MCP files. Subdirectories were not scanned.",
                severity=Severity.INFO,
                status="passed",
                certainty=Certainty.CONFIRMED,
                impact="Only the selected project directory was accessed.",
                repair=[],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )
        elif state == "missing":
            self._add(
                "MCP_CWD_MISSING",
                "Selected project directory does not exist",
                "The selected project directory is missing or is not a directory.",
                severity=Severity.ERROR,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=["The directory was moved or deleted after selection."],
                impact="Project-level MCP configuration could not be checked.",
                repair=["Select an existing local project directory and rescan."],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )
        else:
            self._add(
                "MCP_CWD_UNSAFE",
                "Selected project directory could not be checked safely",
                "The selected project directory is not a local fixed-volume normal directory.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=[
                    "The directory uses a remote path, a reparse point, or an unsupported location."
                ],
                impact="Project-level MCP configuration was not checked.",
                repair=["Select a normal directory on a local fixed volume and rescan."],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )

    def _add_json_servers(
        self,
        mapping: object,
        *,
        client: str,
        scope: str,
        base_dir: str | None,
        docs: str,
        title: str,
    ) -> bool:
        if not isinstance(mapping, dict):
            self._structure_error(
                client,
                scope,
                f"{title} must be a JSON object of server definitions.",
                docs=docs,
            )
            return False
        if not mapping:
            self._add(
                "MCP_NO_SERVERS",
                f"{client} {scope} MCP config has no servers",
                "The MCP server container is empty.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[],
                impact="No MCP server will be loaded from this scope.",
                repair=["Add documented server entries if MCP is intended."],
                docs_url=docs,
            )
            return True
        if len(mapping) > _MAX_SERVER_COUNT:
            self._add(
                "MCP_CONFIG_UNREADABLE",
                f"{client} {scope} MCP config has too many server entries",
                "The server container exceeds the static review limit.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The configuration contains an unusually large number of servers."],
                impact="The server entries were not checked.",
                repair=["Review the configuration manually and reduce the number of entries."],
                docs_url=docs,
            )
            return False
        added = 0
        for raw_name, data in mapping.items():
            name = _s(raw_name, _MAX_SERVER_NAME)
            if not isinstance(data, dict):
                self._structure_error(
                    client,
                    scope,
                    f"Server '{name}' must be an object, not a scalar or list.",
                    docs=docs,
                )
                continue
            self.servers.append(
                _Server(client=client, scope=scope, name=name, data=data, base_dir=base_dir)
            )
            added += 1
        if added == 0:
            self._add(
                "MCP_NO_SERVERS",
                f"{client} {scope} MCP config has no valid servers",
                "No usable MCP server objects were found.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[],
                impact="No MCP server will be loaded from this scope.",
                repair=["Correct the server entries if MCP is intended."],
                docs_url=docs,
            )
        return added > 0

    def _config_present(
        self,
        client: str,
        scope: str,
        count: int,
        *,
        docs: str,
        extra: str = "",
        category: DiagnosticCategory = DiagnosticCategory.MCP,
    ) -> None:
        suffix = f" {extra}" if extra else ""
        self._add(
            "MCP_CONFIG_PRESENT",
            f"{client} {scope} MCP config parsed",
            f"The configuration file was parsed; {count} MCP server(s) found.{suffix}",
            severity=Severity.INFO,
            status="passed",
            certainty=Certainty.CONFIRMED,
            impact="MCP server entries from this scope can be checked statically.",
            repair=[],
            docs_url=docs,
            category=category,
        )

    # --------------------------------------------------------------- configs
    def _claude_settings(self, profile: str | None) -> None:
        if profile is None:
            self._add(
                "CLAUDE_CODE_SETTINGS_UNREADABLE",
                "Claude Code user settings could not be checked",
                "The current user profile could not be resolved to a safe local directory.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The user profile folder is unavailable or unsafe."],
                impact="Claude Code MCP approval settings were not checked.",
                repair=["Run the scan under a normal local Windows user profile."],
                docs_url=MCP_DOCS_CLAUDE_SETTINGS,
                category=DiagnosticCategory.AI_TOOLS,
            )
        else:
            self._settings_file(
                ntpath.join(profile, ".claude", "settings.json"),
                scope="user",
                required=True,
            )
        if self.project_root is not None:
            for name in ("settings.json", "settings.local.json"):
                self._settings_file(
                    ntpath.join(self.project_root, ".claude", name),
                    scope="project",
                    required=False,
                )

    def _settings_file(self, path: str, *, scope: str, required: bool) -> None:
        read = _read_utf8_file(path, _MAX_SETTINGS_BYTES)
        if read.status == "missing":
            if required:
                self._add(
                    "CLAUDE_CODE_SETTINGS_MISSING",
                    "Claude Code user settings not found",
                    "The user settings file does not exist at the documented location.",
                    severity=Severity.INFO,
                    status="found",
                    certainty=Certainty.CONFIRMED,
                    causes=["The file has not been created."],
                    impact="Claude Code uses defaults for MCP approval settings.",
                    repair=["Create the settings file only if you need explicit MCP approvals."],
                    docs_url=MCP_DOCS_CLAUDE_SETTINGS,
                    category=DiagnosticCategory.AI_TOOLS,
                )
            return
        if read.status != "ok":
            if read.status == "syntax_error":
                self._add(
                    "CLAUDE_CODE_SETTINGS_INVALID",
                    "Claude Code settings could not be parsed",
                    read.detail or "The settings file is not valid JSON.",
                    severity=Severity.ERROR,
                    status="error",
                    certainty=Certainty.CONFIRMED,
                    causes=["The file is not valid JSON."],
                    impact="Claude Code may ignore the settings file.",
                    repair=["Fix the JSON syntax and rescan."],
                    docs_url=MCP_DOCS_CLAUDE_SETTINGS,
                    category=DiagnosticCategory.AI_TOOLS,
                )
            else:
                self._add(
                    "CLAUDE_CODE_SETTINGS_UNREADABLE",
                    "Claude Code settings could not be checked",
                    "The settings file could not be read safely.",
                    severity=Severity.WARNING,
                    status="skipped",
                    certainty=Certainty.UNVERIFIED,
                    causes=["The path is unsupported, too large, or locked."],
                    impact="MCP approval settings were not checked.",
                    repair=["Use a normal local settings file and retry."],
                    docs_url=MCP_DOCS_CLAUDE_SETTINGS,
                    category=DiagnosticCategory.AI_TOOLS,
                )
            return
        parsed, duplicates, error, line, column = _parse_json(read.text)
        if error:
            self._add(
                "CLAUDE_CODE_SETTINGS_INVALID",
                "Claude Code settings could not be parsed",
                f"The settings file is not valid JSON{_location(line, column)}.",
                severity=Severity.ERROR,
                status="error",
                certainty=Certainty.CONFIRMED,
                causes=["The file is not valid JSON."],
                impact="Claude Code may ignore the settings file.",
                repair=["Fix the JSON syntax and rescan."],
                docs_url=MCP_DOCS_CLAUDE_SETTINGS,
                category=DiagnosticCategory.AI_TOOLS,
            )
            return
        if duplicates:
            self._duplicate_keys(
                len(duplicates), client="Claude Code", docs=MCP_DOCS_CLAUDE_SETTINGS
            )
        if not isinstance(parsed, dict):
            self._add(
                "CLAUDE_CODE_SETTINGS_INVALID",
                "Claude Code settings structure is invalid",
                "The top-level settings value must be a JSON object.",
                severity=Severity.ERROR,
                status="error",
                certainty=Certainty.CONFIRMED,
                causes=["The file does not contain a JSON object."],
                impact="Claude Code may ignore the settings file.",
                repair=["Replace the top-level value with a JSON object."],
                docs_url=MCP_DOCS_CLAUDE_SETTINGS,
                category=DiagnosticCategory.AI_TOOLS,
            )
            return
        invalid: list[str] = []
        for key, target in (
            ("disabledMcpjsonServers", self.disabled_project_servers),
            ("enabledMcpjsonServers", self.enabled_project_servers),
        ):
            if key not in parsed:
                continue
            value = parsed[key]
            if not _is_string_list(value):
                invalid.append(key)
                continue
            target.update(value)
        if "enableAllProjectMcpServers" in parsed:
            value = parsed["enableAllProjectMcpServers"]
            if isinstance(value, bool):
                self.enable_all_project = value
            else:
                invalid.append("enableAllProjectMcpServers")
        if invalid:
            self._add(
                "CLAUDE_CODE_SETTINGS_INVALID",
                "Claude Code settings has invalid MCP approval fields",
                "These fields have an unsupported type: " + ", ".join(sorted(invalid)) + ".",
                severity=Severity.ERROR,
                status="error",
                certainty=Certainty.CONFIRMED,
                causes=["A documented MCP approval field has a wrong type."],
                impact="Claude Code may ignore the field or the settings file.",
                repair=[
                    "Set disabledMcpjsonServers/enabledMcpjsonServers to string arrays and enableAllProjectMcpServers to a boolean."
                ],
                docs_url=MCP_DOCS_CLAUDE_SETTINGS,
                category=DiagnosticCategory.AI_TOOLS,
            )
        self._add(
            "CLAUDE_CODE_SETTINGS_PRESENT",
            f"Claude Code {scope} settings found",
            f"The {scope} settings file was parsed for MCP approval fields.",
            severity=Severity.INFO,
            status="passed",
            certainty=Certainty.CONFIRMED,
            impact="MCP approval and disabling fields can be checked.",
            repair=[],
            docs_url=MCP_DOCS_CLAUDE_SETTINGS,
            category=DiagnosticCategory.AI_TOOLS,
        )

    def _claude_user_config(self, profile: str | None) -> None:
        if profile is None:
            self._add(
                "CLAUDE_CODE_CONFIG_UNREADABLE",
                "Claude Code user config could not be checked",
                "The current user profile could not be resolved to a safe local directory.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The user profile folder is unavailable or unsafe."],
                impact="User-scope MCP configuration was not checked.",
                repair=["Run the scan under a normal local Windows user profile."],
                docs_url=MCP_DOCS_CLAUDE_MCP,
                category=DiagnosticCategory.AI_TOOLS,
            )
            return
        path = ntpath.join(profile, ".claude.json")
        read = _read_utf8_file(path, _MAX_CLAUDE_CONFIG_BYTES)
        if read.status == "missing":
            self._add(
                "CLAUDE_CODE_CONFIG_MISSING",
                "Claude Code user config not found",
                "No ~/.claude.json file was found for the current user.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=["Claude Code has not created its user configuration file."],
                impact="No user-scope MCP servers were loaded from this file.",
                repair=[
                    "Create the user configuration through Claude Code if MCP servers are intended."
                ],
                docs_url=MCP_DOCS_CLAUDE_MCP,
                category=DiagnosticCategory.AI_TOOLS,
            )
            return
        if read.status != "ok":
            self._add(
                "CLAUDE_CODE_CONFIG_UNREADABLE",
                "Claude Code user config could not be checked",
                "The user configuration file could not be read safely.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The file is too large, locked, or uses an unsupported path."],
                impact="User-scope MCP configuration was not checked.",
                repair=["Use a normal local configuration file and retry."],
                docs_url=MCP_DOCS_CLAUDE_MCP,
                category=DiagnosticCategory.AI_TOOLS,
            )
            return
        parsed, duplicates, error, line, column = _parse_json(read.text)
        if error:
            self._syntax_error(
                "Claude Code",
                "user",
                line=line,
                column=column,
                kind="JSON",
                docs=MCP_DOCS_CLAUDE_MCP,
                category=DiagnosticCategory.MCP,
                rule_id="CLAUDE_CODE_CONFIG_SYNTAX_ERROR",
            )
            return
        if duplicates:
            self._duplicate_keys(len(duplicates), client="Claude Code", docs=MCP_DOCS_CLAUDE_MCP)
        if not isinstance(parsed, dict):
            self._structure_error(
                "Claude Code",
                "user",
                "The top-level Claude Code configuration must be a JSON object.",
                docs=MCP_DOCS_CLAUDE_MCP,
            )
            return
        count_before = len(self.servers)
        mcp = parsed.get("mcpServers")
        if mcp is not None:
            self._add_json_servers(
                mcp,
                client="Claude Code",
                scope="user",
                base_dir=None,
                docs=MCP_DOCS_CLAUDE_MCP,
                title="mcpServers",
            )
        else:
            self._add(
                "MCP_NO_SERVERS",
                "Claude Code user MCP config has no servers",
                "No user-scope mcpServers object is present in the Claude Code user config.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[],
                impact="No user-scope MCP servers were loaded from this file.",
                repair=["Add user-scope MCP servers if intended."],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )
        count = len(self.servers) - count_before
        self._add(
            "CLAUDE_CODE_CONFIG_PRESENT",
            "Claude Code user config found",
            f"The user config was parsed; {count} user-scope MCP server(s) found.",
            severity=Severity.INFO,
            status="passed",
            certainty=Certainty.CONFIRMED,
            impact="Claude Code user-scope MCP configuration can be checked statically.",
            repair=[],
            docs_url=MCP_DOCS_CLAUDE_MCP,
            category=DiagnosticCategory.AI_TOOLS,
        )
        if self.project_root is None:
            return
        projects = parsed.get("projects")
        if projects is None:
            self._add(
                "MCP_CONFIG_MISSING",
                "Claude Code local-scope MCP config not found",
                "The selected project has no entry in the Claude Code user configuration.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[
                    "The project has not been opened by Claude Code or has no local-scope server."
                ],
                impact="No local-scope MCP servers were loaded for this project.",
                repair=[
                    "Open the project in Claude Code or add a local-scope MCP server if intended."
                ],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )
            return
        if not isinstance(projects, dict):
            self._structure_error(
                "Claude Code",
                "user",
                "The projects field must be a JSON object.",
                docs=MCP_DOCS_CLAUDE_MCP,
            )
            return
        entry_key = None
        target = _path_identity(self.project_root)
        for key in projects:
            if isinstance(key, str) and _path_identity(key) == target:
                entry_key = key
                break
        if entry_key is None:
            self._add(
                "MCP_CONFIG_MISSING",
                "Claude Code local-scope MCP config not found",
                "The selected project has no matching entry in the Claude Code user configuration.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[
                    "The project has not been opened by Claude Code or has no local-scope server."
                ],
                impact="No local-scope MCP servers were loaded for this project.",
                repair=[
                    "Open the project in Claude Code or add a local-scope MCP server if intended."
                ],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )
            return
        entry = projects[entry_key]
        if not isinstance(entry, dict):
            self._structure_error(
                "Claude Code",
                "user",
                "The selected project entry in ~/.claude.json must be a JSON object.",
                docs=MCP_DOCS_CLAUDE_MCP,
            )
            return
        local_before = len(self.servers)
        local_mcp = entry.get("mcpServers")
        if local_mcp is not None:
            self._add_json_servers(
                local_mcp,
                client="Claude Code",
                scope="local",
                base_dir=self.project_root,
                docs=MCP_DOCS_CLAUDE_MCP,
                title="mcpServers",
            )
        disabled = entry.get("disabledMcpServers")
        if disabled is not None:
            if _is_string_list(disabled):
                self.disabled_context_servers.update(disabled)
            else:
                self._structure_error(
                    "Claude Code",
                    "local",
                    "disabledMcpServers must be an array of server names.",
                    docs=MCP_DOCS_CLAUDE_MCP,
                )
        if len(self.servers) > local_before:
            self._add(
                "MCP_CONFIG_PRESENT",
                "Claude Code local-scope MCP config parsed",
                f"The selected project entry was parsed; {len(self.servers) - local_before} local-scope MCP server(s) found.",
                severity=Severity.INFO,
                status="passed",
                certainty=Certainty.CONFIRMED,
                impact="Local-scope MCP configuration can be checked statically.",
                repair=[],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )

    def _codex_user_config(self, profile: str | None) -> None:
        if profile is None:
            return
        path = ntpath.join(profile, ".codex", "config.toml")
        read = _read_utf8_file(path, _MAX_CODEX_CONFIG_BYTES)
        if read.status == "missing":
            return
        if read.status == "syntax_error":
            self._syntax_error(
                "Codex",
                "user",
                line=None,
                column=None,
                kind="TOML",
                docs=MCP_DOCS_CODEX_CONFIG,
            )
            return
        if read.status != "ok":
            return
        parsed, error, line, column = _parse_toml(read.text)
        if error:
            self._syntax_error(
                "Codex",
                "user",
                line=line,
                column=column,
                kind="TOML",
                docs=MCP_DOCS_CODEX_CONFIG,
            )
            return
        if not isinstance(parsed, dict):
            self._structure_error(
                "Codex",
                "user",
                "The top-level Codex configuration must be a TOML table.",
                docs=MCP_DOCS_CODEX_CONFIG,
            )
            return
        count_before = len(self.servers)
        mcp = parsed.get("mcp_servers")
        if mcp is not None:
            self._add_toml_servers(mcp, scope="user", base_dir=None, title="mcp_servers")
        else:
            self._add(
                "MCP_NO_SERVERS",
                "Codex user MCP config has no servers",
                "No mcp_servers table is present in the Codex user config.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[],
                impact="No user-scope MCP servers were loaded from this file.",
                repair=["Add an mcp_servers table if MCP is intended."],
                docs_url=MCP_DOCS_CODEX_MCP,
            )
        self._config_present(
            "Codex", "user", len(self.servers) - count_before, docs=MCP_DOCS_CODEX_MCP
        )

    def _add_toml_servers(
        self, mapping: object, *, scope: str, base_dir: str | None, title: str
    ) -> None:
        if not isinstance(mapping, dict):
            self._structure_error(
                "Codex",
                scope,
                f"{title} must be a TOML table of server definitions.",
                docs=MCP_DOCS_CODEX_MCP,
            )
            return
        if not mapping:
            self._add(
                "MCP_NO_SERVERS",
                f"Codex {scope} MCP config has no servers",
                "The MCP server table is empty.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[],
                impact="No MCP server will be loaded from this scope.",
                repair=["Add documented server entries if MCP is intended."],
                docs_url=MCP_DOCS_CODEX_MCP,
            )
            return
        if len(mapping) > _MAX_SERVER_COUNT:
            self._add(
                "MCP_CONFIG_UNREADABLE",
                f"Codex {scope} MCP config has too many server entries",
                "The server table exceeds the static review limit.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The configuration contains an unusually large number of servers."],
                impact="The server entries were not checked.",
                repair=["Review the configuration manually and reduce the number of entries."],
                docs_url=MCP_DOCS_CODEX_MCP,
            )
            return
        for raw_name, data in mapping.items():
            name = _s(raw_name, _MAX_SERVER_NAME)
            if not isinstance(data, dict):
                self._structure_error(
                    "Codex",
                    scope,
                    f"Server '{name}' must be a table, not a scalar or array.",
                    docs=MCP_DOCS_CODEX_MCP,
                )
                continue
            self.servers.append(
                _Server(client="Codex", scope=scope, name=name, data=data, base_dir=base_dir)
            )

    def _codex_project_config(self) -> None:
        if self.project_root is None:
            return
        path = ntpath.join(self.project_root, ".codex", "config.toml")
        read = _read_utf8_file(path, _MAX_CODEX_CONFIG_BYTES)
        if read.status == "missing":
            self._add(
                "MCP_CONFIG_MISSING",
                "Codex project MCP config not found",
                "No .codex/config.toml file was found in the selected project.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=["The project does not define a project-level Codex config."],
                impact="No project-scope MCP servers were loaded for Codex.",
                repair=[
                    "Add .codex/config.toml to the project if project-scope servers are intended."
                ],
                docs_url=MCP_DOCS_CODEX_MCP,
            )
            return
        if read.status != "ok":
            self._config_read_failure(
                read,
                client="Codex",
                scope="project",
                title_prefix="",
                docs=MCP_DOCS_CODEX_CONFIG,
                category=DiagnosticCategory.MCP,
            )
            return
        parsed, error, line, column = _parse_toml(read.text)
        if error:
            self._syntax_error(
                "Codex",
                "project",
                line=line,
                column=column,
                kind="TOML",
                docs=MCP_DOCS_CODEX_CONFIG,
            )
            return
        if not isinstance(parsed, dict):
            self._structure_error(
                "Codex",
                "project",
                "The project Codex configuration must be a TOML table.",
                docs=MCP_DOCS_CODEX_CONFIG,
            )
            return
        count_before = len(self.servers)
        mcp = parsed.get("mcp_servers")
        if mcp is not None:
            self._add_toml_servers(
                mcp, scope="project", base_dir=self.project_root, title="mcp_servers"
            )
        else:
            self._add(
                "MCP_NO_SERVERS",
                "Codex project MCP config has no servers",
                "No mcp_servers table is present in the project Codex config.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=[],
                impact="No project-scope MCP servers were loaded from this file.",
                repair=["Add an mcp_servers table if project-scope servers are intended."],
                docs_url=MCP_DOCS_CODEX_MCP,
            )
        self._config_present(
            "Codex",
            "project",
            len(self.servers) - count_before,
            docs=MCP_DOCS_CODEX_MCP,
            extra="Codex loads project-level config only for trusted projects; trust was not verified.",
        )

    def _claude_project_config(self) -> None:
        if self.project_root is None:
            return
        path = ntpath.join(self.project_root, ".mcp.json")
        read = _read_utf8_file(path, _MAX_MCP_JSON_BYTES)
        if read.status == "missing":
            self._add(
                "MCP_CONFIG_MISSING",
                "Claude Code project MCP config not found",
                "No .mcp.json file was found in the selected project.",
                severity=Severity.INFO,
                status="found",
                certainty=Certainty.CONFIRMED,
                causes=["The project does not define a .mcp.json file."],
                impact="No project-scope MCP servers were loaded for Claude Code.",
                repair=["Add .mcp.json to the project if project-scope servers are intended."],
                docs_url=MCP_DOCS_CLAUDE_MCP,
            )
            return
        if read.status != "ok":
            self._config_read_failure(
                read,
                client="Claude Code",
                scope="project",
                title_prefix="",
                docs=MCP_DOCS_CLAUDE_MCP,
                category=DiagnosticCategory.MCP,
            )
            return
        parsed, duplicates, error, line, column = _parse_json(read.text)
        if error:
            self._syntax_error(
                "Claude Code",
                "project",
                line=line,
                column=column,
                kind="JSON",
                docs=MCP_DOCS_CLAUDE_MCP,
            )
            return
        if duplicates:
            self._duplicate_keys(len(duplicates), client="Claude Code", docs=MCP_DOCS_CLAUDE_MCP)
        if not isinstance(parsed, dict):
            self._structure_error(
                "Claude Code",
                "project",
                "The top-level .mcp.json value must be a JSON object.",
                docs=MCP_DOCS_CLAUDE_MCP,
            )
            return
        count_before = len(self.servers)
        mcp = parsed.get("mcpServers")
        if mcp is None:
            self._structure_error(
                "Claude Code",
                "project",
                "The .mcp.json file must contain an mcpServers object.",
                docs=MCP_DOCS_CLAUDE_MCP,
            )
        else:
            self._add_json_servers(
                mcp,
                client="Claude Code",
                scope="project",
                base_dir=self.project_root,
                docs=MCP_DOCS_CLAUDE_MCP,
                title="mcpServers",
            )
        if mcp is not None:
            self._config_present(
                "Claude Code",
                "project",
                len(self.servers) - count_before,
                docs=MCP_DOCS_CLAUDE_MCP,
                extra="Project servers may require approval in Claude Code.",
            )

    # ------------------------------------------------------------- cross-scope
    def _cross_scope_duplicates(self) -> None:
        grouped: dict[tuple[str, str], list[_Server]] = {}
        for server in self.servers:
            grouped.setdefault((server.client, server.name), []).append(server)
        for (client, name), group in grouped.items():
            scopes = {server.scope for server in group}
            if len(scopes) < 2:
                continue
            signatures = {server.signature() for server in group}
            ordered = ", ".join(sorted(scopes))
            if len(signatures) == 1:
                self._add(
                    "MCP_DUPLICATE_SERVER",
                    f"{client} MCP server '{name}' is defined in multiple scopes",
                    f"The same definition appears in these scopes: {ordered}. Verify which scope is intended.",
                    severity=Severity.INFO,
                    status="found",
                    certainty=Certainty.CONFIRMED,
                    causes=["The same server name appears in more than one scope."],
                    impact="A duplicate definition can be confusing but does not itself break configuration.",
                    repair=[
                        "Keep one definition or make sure the scope precedence is intentional."
                    ],
                    docs_url=MCP_DOCS_CLAUDE_MCP if client == "Claude Code" else MCP_DOCS_CODEX_MCP,
                )
            else:
                self._add(
                    "MCP_CONFLICT_SERVER",
                    f"{client} MCP server '{name}' has conflicting definitions",
                    f"Different definitions appear in these scopes: {ordered}. Scope precedence determines which one is used.",
                    severity=Severity.WARNING,
                    status="found",
                    certainty=Certainty.CONFIRMED,
                    causes=[
                        "The same server name has different transport, command, arguments, or URL values."
                    ],
                    impact="The client may use a definition other than the one you expect.",
                    repair=["Keep one definition or align the definitions across scopes."],
                    docs_url=MCP_DOCS_CLAUDE_MCP if client == "Claude Code" else MCP_DOCS_CODEX_MCP,
                )

    # -------------------------------------------------------------- evaluation
    def _evaluate_servers(self) -> None:
        for server in self.servers:
            self._evaluate_server(server)

    def _server_label(self, server: _Server) -> str:
        return f"{server.client} {server.scope} MCP server '{server.name}'"

    def _server_title(self, server: _Server, tail: str) -> str:
        return f"{self._server_label(server)} {tail}"

    def _evaluate_server(self, server: _Server) -> None:
        if server.client == "Codex":
            self._evaluate_codex_server(server)
        else:
            self._evaluate_claude_server(server)

    def _disabled_reason(self, server: _Server) -> str | None:
        if server.client == "Codex":
            if server.data.get("enabled") is False:
                return "enabled = false in the Codex server table"
            return None
        if server.scope == "project" and server.name in self.disabled_project_servers:
            return "named in Claude Code disabledMcpjsonServers"
        if self.project_root is not None and server.name in self.disabled_context_servers:
            return "named in the selected project's disabledMcpServers list"
        return None

    def _emit_disabled(self, server: _Server, reason: str) -> None:
        self._add(
            "MCP_SERVER_DISABLED",
            self._server_title(server, "is disabled"),
            f"{server.client} {server.scope} scope: {reason}.",
            severity=Severity.INFO,
            status="found",
            certainty=Certainty.CONFIRMED,
            causes=[reason],
            impact="The client will not start this server while it remains disabled.",
            repair=["Re-enable the server in the client if it is intended to run."],
            docs_url=MCP_DOCS_CLAUDE_MCP if server.client == "Claude Code" else MCP_DOCS_CODEX_MCP,
        )

    def _emit_invalid_fields(self, server: _Server, fields: list[str], docs: str) -> None:
        self._add(
            "MCP_SERVER_INVALID_FIELD",
            self._server_title(server, "has invalid field(s)"),
            "Unsupported or mistyped field(s): " + ", ".join(sorted(fields)) + ".",
            severity=Severity.ERROR,
            status="error",
            certainty=Certainty.CONFIRMED,
            causes=["A field has a type or value that is not valid for the documented MCP schema."],
            impact="The client may reject or ignore this server entry.",
            repair=["Correct the listed field(s) to the documented type and rescan."],
            docs_url=docs,
        )

    def _emit_missing_required(self, server: _Server, detail: str, docs: str) -> None:
        self._add(
            "MCP_SERVER_MISSING_REQUIRED",
            self._server_title(server, "is missing a required field"),
            detail,
            severity=Severity.ERROR,
            status="error",
            certainty=Certainty.CONFIRMED,
            causes=["The entry does not define the required command or URL for its transport."],
            impact="The server cannot be started or connected.",
            repair=["Add the required command (stdio) or URL (remote) field and rescan."],
            docs_url=docs,
        )

    def _emit_conflict(self, server: _Server, detail: str, docs: str) -> None:
        self._add(
            "MCP_SERVER_CONFLICT",
            self._server_title(server, "has conflicting transport fields"),
            detail,
            severity=Severity.ERROR,
            status="error",
            certainty=Certainty.CONFIRMED,
            causes=["The entry mixes fields for more than one transport."],
            impact="The client may ignore the entry or choose an unintended transport.",
            repair=["Use either command/args for stdio or url for a remote server, not both."],
            docs_url=docs,
        )

    def _emit_ok(
        self, server: _Server, transport: str, docs: str, *, install_location: str = ""
    ) -> None:
        self._add(
            "MCP_SERVER_OK",
            self._server_title(server, "passes static checks"),
            f"{server.client} {server.scope} scope: {transport} server; no static configuration issue was found.",
            severity=Severity.INFO,
            status="passed",
            certainty=Certainty.CONFIRMED,
            impact="The server entry looks structurally valid; this does not prove it will start.",
            repair=[],
            docs_url=docs,
            install_location=redact_text(install_location) if install_location else "",
        )

    def _emit_remote_static(self, server: _Server, transport: str, docs: str) -> None:
        self._add(
            "MCP_REMOTE_STATIC_ONLY",
            self._server_title(server, "remote URL has valid static syntax"),
            f"{server.client} {server.scope} scope: {transport} URL is syntactically valid; no network request or connectivity test was made.",
            severity=Severity.INFO,
            status="passed",
            certainty=Certainty.CONFIRMED,
            impact="Remote availability, authentication, and tool discovery are not verified.",
            repair=[],
            docs_url=docs,
        )

    # ------------------------------------------------------------ codex fields
    def _evaluate_codex_server(self, server: _Server) -> None:
        data = server.data
        docs = MCP_DOCS_CODEX_MCP
        invalid: list[str] = []
        if "command" in data and not _is_nonempty_text(data.get("command")):
            invalid.append("command")
        if "args" in data:
            args = data.get("args")
            if not _is_string_list(args) or len(args) > _MAX_ARGS:
                invalid.append("args")
        if "env" in data and not _is_string_map(data.get("env")):
            invalid.append("env")
        if "env_vars" in data and not self._valid_codex_env_vars(data.get("env_vars")):
            invalid.append("env_vars")
        if "cwd" in data and not _is_nonempty_text(data.get("cwd")):
            invalid.append("cwd")
        if "url" in data and not _is_nonempty_text(data.get("url")):
            invalid.append("url")
        if "bearer_token_env_var" in data and not _is_nonempty_text(
            data.get("bearer_token_env_var")
        ):
            invalid.append("bearer_token_env_var")
        if "http_headers" in data and not _is_string_map(data.get("http_headers")):
            invalid.append("http_headers")
        if "env_http_headers" in data and not _is_string_map(data.get("env_http_headers")):
            invalid.append("env_http_headers")
        if "enabled" in data and not isinstance(data.get("enabled"), bool):
            invalid.append("enabled")
        if "required" in data and not isinstance(data.get("required"), bool):
            invalid.append("required")
        for key in ("startup_timeout_sec", "tool_timeout_sec"):
            if key in data and (not _is_number(data.get(key)) or data.get(key) <= 0):
                invalid.append(key)
        for key in ("enabled_tools", "disabled_tools"):
            if key in data and not _is_string_list(data.get(key)):
                invalid.append(key)
        if (
            "default_tools_approval_mode" in data
            and data.get("default_tools_approval_mode") not in _CODEX_APPROVAL_MODES
        ):
            invalid.append("default_tools_approval_mode")
        if "tools" in data and not isinstance(data.get("tools"), dict):
            invalid.append("tools")
        if "url" in data and isinstance(data.get("url"), str) and not _parse_url(data["url"]):
            invalid.append("url")
        if invalid:
            self._emit_invalid_fields(server, invalid, docs)

        has_command = "command" in data
        has_url = "url" in data
        if has_command and has_url:
            self._emit_conflict(
                server, "Both command and url are defined; choose stdio or streamable HTTP.", docs
            )
            return
        if not has_command and not has_url:
            self._emit_missing_required(
                server, "Neither command (stdio) nor url (streamable HTTP) is defined.", docs
            )
            return
        if self._disabled_reason(server) is not None:
            self._emit_disabled(server, self._disabled_reason(server) or "disabled")
            return
        if invalid:
            return
        if has_url:
            if not self._emit_missing_env_refs(server, self._codex_env_refs(data), docs):
                self._emit_remote_static(server, "streamable HTTP", docs)
            return
        command = data.get("command")
        if not isinstance(command, str):
            return
        cwd_value = data.get("cwd") if isinstance(data.get("cwd"), str) else None
        base_dir = server.base_dir
        if isinstance(cwd_value, str) and (
            ntpath.splitdrive(cwd_value)[0] != "" or ntpath.isabs(cwd_value)
        ):
            base_dir = cwd_value
        before = len(self.diagnostics)
        resolved = self._check_command_and_environment(
            server,
            command=command,
            args=data.get("args") if isinstance(data.get("args"), list) else [],
            base_dir=base_dir,
            docs=docs,
            env_refs=self._codex_env_refs(data),
            cwd=cwd_value,
            docs_for_env=MCP_DOCS_CODEX_MCP,
        )
        if len(self.diagnostics) == before:
            self._emit_ok(server, "stdio", docs, install_location=resolved or "")

    @staticmethod
    def _valid_codex_env_vars(value: object) -> bool:
        if not isinstance(value, list):
            return False
        for item in value:
            if isinstance(item, str):
                continue
            if not isinstance(item, dict):
                return False
            if not _is_nonempty_text(item.get("name")):
                return False
            source = item.get("source")
            if source is not None and source not in {"local", "remote"}:
                return False
        return True

    def _codex_env_refs(self, data: dict[str, Any]) -> list[tuple[str, bool]]:
        refs: list[tuple[str, bool]] = []
        env_vars = data.get("env_vars")
        if isinstance(env_vars, list):
            for item in env_vars:
                if isinstance(item, str):
                    refs.append((item, False))
                elif isinstance(item, dict):
                    name = item.get("name")
                    source = item.get("source", "local")
                    if isinstance(name, str) and source != "remote":
                        refs.append((name, False))
        bearer = data.get("bearer_token_env_var")
        if isinstance(bearer, str):
            refs.append((bearer, False))
        headers = data.get("env_http_headers")
        if isinstance(headers, dict):
            for value in headers.values():
                if isinstance(value, str):
                    refs.append((value, False))
        return refs

    # ----------------------------------------------------------- claude fields
    def _evaluate_claude_server(self, server: _Server) -> None:
        data = server.data
        docs = MCP_DOCS_CLAUDE_MCP
        invalid: list[str] = []
        type_value = data.get("type")
        if type_value is not None and (
            not isinstance(type_value, str) or type_value not in _CLAUDE_TYPES
        ):
            invalid.append("type")
        if "command" in data and not _is_nonempty_text(data.get("command")):
            invalid.append("command")
        if "args" in data:
            args = data.get("args")
            if not _is_string_list(args) or len(args) > _MAX_ARGS:
                invalid.append("args")
        if "env" in data and not _is_string_map(data.get("env")):
            invalid.append("env")
        if "url" in data and not _is_nonempty_text(data.get("url")):
            invalid.append("url")
        if "headers" in data and not _is_string_map(data.get("headers")):
            invalid.append("headers")
        if "headersHelper" in data and not _is_nonempty_text(data.get("headersHelper")):
            invalid.append("headersHelper")
        if "timeout" in data and (
            not _is_number(data.get("timeout")) or data.get("timeout") < 1000
        ):
            invalid.append("timeout")
        if "alwaysLoad" in data and not isinstance(data.get("alwaysLoad"), bool):
            invalid.append("alwaysLoad")
        if "url" in data and isinstance(data.get("url"), str):
            schemes = _WS_SCHEMES if type_value == "ws" else _URL_SCHEMES
            if not _parse_url(data["url"], schemes):
                invalid.append("url")
        if isinstance(type_value, str) and type_value == "sdk":
            self._add(
                "MCP_SERVER_UNSUPPORTED_TRANSPORT",
                self._server_title(server, "uses an SDK-managed transport"),
                "The SDK transport is registered by an SDK host and cannot be verified from a configuration file.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=[
                    "The server uses the sdk transport instead of a static stdio or remote entry."
                ],
                impact="Configuration correctness cannot be confirmed by static inspection.",
                repair=["Verify the server through the SDK host that registers it."],
                docs_url=docs,
            )
            return
        if invalid:
            self._emit_invalid_fields(server, invalid, docs)

        has_url = "url" in data
        has_command = "command" in data
        if type_value is None:
            if has_url:
                self._emit_missing_required(
                    server,
                    "A url is defined without a type. Claude Code reads entries without a type as stdio, so a url needs type http, sse, or ws.",
                    docs,
                )
                return
            transport = "stdio"
        elif type_value in _CLAUDE_REMOTE_TYPES:
            transport = type_value
            if not has_url:
                self._emit_missing_required(
                    server, f"The {transport} transport requires a url.", docs
                )
                return
            if has_command:
                self._emit_conflict(
                    server, "A remote transport type is combined with a command.", docs
                )
                return
        else:
            transport = "stdio"
            if not has_command:
                self._emit_missing_required(server, "The stdio transport requires a command.", docs)
                return
            if has_url:
                self._emit_conflict(server, "A stdio entry also defines a url.", docs)
                return
        if self._disabled_reason(server) is not None:
            self._emit_disabled(server, self._disabled_reason(server) or "disabled")
            return
        if invalid:
            return
        if transport != "stdio":
            schemes = _WS_SCHEMES if transport == "ws" else _URL_SCHEMES
            if not _parse_url(data.get("url"), schemes):
                return
            refs = []
            for value in _collect_strings(
                {
                    "url": data.get("url"),
                    "headers": data.get("headers"),
                    "headersHelper": data.get("headersHelper"),
                }
            ):
                refs.extend(_env_refs(value))
            if not self._emit_missing_env_refs(server, refs, docs):
                self._emit_remote_static(server, transport, docs)
            return
        command = data.get("command")
        if not isinstance(command, str):
            return
        refs = []
        for value in _collect_strings(
            {
                "command": command,
                "args": data.get("args"),
                "env": data.get("env"),
                "url": data.get("url"),
                "headers": data.get("headers"),
                "headersHelper": data.get("headersHelper"),
            }
        ):
            refs.extend(_env_refs(value))
        before = len(self.diagnostics)
        resolved = self._check_command_and_environment(
            server,
            command=command,
            args=data.get("args") if isinstance(data.get("args"), list) else [],
            base_dir=server.base_dir,
            docs=docs,
            env_refs=refs,
            cwd=None,
        )
        if len(self.diagnostics) == before:
            self._emit_ok(server, "stdio", docs, install_location=resolved or "")

    # ------------------------------------------------------ command/environment
    def _check_command_and_environment(
        self,
        server: _Server,
        *,
        command: str,
        args: object,
        base_dir: str | None,
        docs: str,
        env_refs: list[tuple[str, bool]],
        cwd: str | None,
        docs_for_env: str | None = None,
    ) -> str | None:
        env_docs = docs_for_env or docs
        resolved_command: str | None = None
        if _looks_like_path(command):
            resolved = _resolve_relative(command, base_dir)
            if resolved is None:
                self._emit_command_unsafe(
                    server,
                    "The command path is relative and cannot be resolved without a working directory.",
                    docs,
                )
            else:
                state = _local_file_state(resolved)
                if state == "missing":
                    self._emit_command_missing(server, resolved, docs)
                elif state != "present":
                    self._emit_command_unsafe(
                        server,
                        "The command path uses an unsupported location or could not be inspected safely.",
                        docs,
                    )
                else:
                    resolved_command = resolved
        else:
            found = find_local_executable(command)
            if found is None:
                self._emit_command_not_found(server, command, docs)
            else:
                resolved_command = found
        if resolved_command is not None and _is_venv_python(resolved_command):
            venv_root = ntpath.dirname(ntpath.dirname(resolved_command))
            cfg = ntpath.join(venv_root, "pyvenv.cfg")
            cfg_state = _local_file_state(cfg)
            if cfg_state == "missing":
                self._emit_venv_invalid(server, resolved_command, docs)
        self._check_scripts(server, args, base_dir, docs)
        if cwd is not None:
            self._check_cwd(server, cwd, docs)
        self._emit_missing_env_refs(server, env_refs, env_docs)
        return resolved_command

    def _emit_command_missing(self, server: _Server, path: str, docs: str) -> None:
        self._add(
            "MCP_COMMAND_PATH_MISSING",
            self._server_title(server, "command path does not exist"),
            f"The configured command path does not exist: {redact_text(_s(path, 240))}.",
            severity=Severity.ERROR,
            status="error",
            certainty=Certainty.CONFIRMED,
            causes=["The command path was moved, deleted, or mistyped."],
            impact="The MCP server cannot start.",
            repair=["Correct the command path or restore the executable, then rescan."],
            docs_url=docs,
            install_location=path,
        )

    def _emit_command_unsafe(self, server: _Server, detail: str, docs: str) -> None:
        self._add(
            "MCP_COMMAND_PATH_UNSAFE",
            self._server_title(server, "command path could not be checked safely"),
            detail,
            severity=Severity.WARNING,
            status="skipped",
            certainty=Certainty.UNVERIFIED,
            causes=[
                "The configured path is relative without a working directory or uses an unsupported location."
            ],
            impact="The command could not be verified.",
            repair=[
                "Use a local fixed-volume path or select the project directory so relative paths can be resolved."
            ],
            docs_url=docs,
        )

    def _emit_command_not_found(self, server: _Server, command: str, docs: str) -> None:
        self._add(
            "MCP_COMMAND_NOT_FOUND",
            self._server_title(server, "command not found"),
            f"The command '{_s(command, 80)}' was not found in the current permitted PATH. The MCP client may use a different environment.",
            severity=Severity.WARNING,
            status="found",
            certainty=Certainty.SUSPECTED,
            causes=["The command is not installed, or it is not on the PATH seen by this scan."],
            impact="The server may fail to start or may start only inside the client's environment.",
            repair=[
                "Install the command or add its directory to PATH; then rescan and verify the client's environment."
            ],
            docs_url=docs,
        )

    def _emit_script_missing(self, server: _Server, path: str, docs: str) -> None:
        self._add(
            "MCP_SCRIPT_PATH_MISSING",
            self._server_title(server, "script path does not exist"),
            f"An explicitly configured local script path does not exist: {redact_text(_s(path, 240))}.",
            severity=Severity.ERROR,
            status="error",
            certainty=Certainty.CONFIRMED,
            causes=[
                "The script was moved, deleted, or the relative path does not match the working directory."
            ],
            impact="The MCP server may fail to start.",
            repair=["Correct the script path or restore the file, then rescan."],
            docs_url=docs,
        )

    def _check_scripts(
        self, server: _Server, args: object, base_dir: str | None, docs: str
    ) -> None:
        if not isinstance(args, list):
            return
        checked = 0
        for arg in args:
            if not isinstance(arg, str) or not _looks_like_script(arg):
                continue
            checked += 1
            if checked > 4:
                break
            resolved = _resolve_relative(arg, base_dir)
            if resolved is None:
                self._emit_script_unverified(server, arg, docs)
                continue
            state = _local_file_state(resolved)
            if state == "missing":
                self._emit_script_missing(server, resolved, docs)
            elif state in {"unsafe", "unreadable"}:
                self._emit_script_unverified(server, resolved, docs)

    def _emit_script_unverified(self, server: _Server, path: str, docs: str) -> None:
        self._add(
            "MCP_SCRIPT_PATH_UNVERIFIED",
            self._server_title(server, "script path could not be verified"),
            "A relative script path could not be resolved, or the path could not be inspected safely: "
            f"{redact_text(_s(path, 240))}.",
            severity=Severity.WARNING,
            status="skipped",
            certainty=Certainty.UNVERIFIED,
            causes=[
                "The script path is relative without a known working directory, or it uses an unsupported location."
            ],
            impact="The MCP server may fail to start, and this static check cannot confirm the script.",
            repair=[
                "Set an absolute local cwd and script path, or verify the relative path manually."
            ],
            docs_url=docs,
        )

    def _check_cwd(self, server: _Server, cwd: str, docs: str) -> None:
        if not ntpath.isabs(cwd) or ntpath.splitdrive(cwd)[0] == "":
            self._add(
                "MCP_CWD_UNSAFE",
                self._server_title(server, "working directory could not be verified"),
                "The configured cwd is relative and cannot be verified statically.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=["The cwd field is not an absolute local path."],
                impact="The server working directory could not be checked.",
                repair=[
                    "Use an absolute local fixed-volume directory for cwd or verify it manually."
                ],
                docs_url=docs,
            )
            return
        state, _ = _validate_directory(cwd)
        if state == "missing":
            self._add(
                "MCP_CWD_MISSING",
                self._server_title(server, "working directory does not exist"),
                "The configured cwd directory does not exist.",
                severity=Severity.ERROR,
                status="error",
                certainty=Certainty.CONFIRMED,
                causes=["The directory was moved or deleted, or the cwd value is mistyped."],
                impact="The server process may fail to start or use the wrong directory.",
                repair=["Correct cwd to an existing local directory and rescan."],
                docs_url=docs,
            )
        elif state == "unsafe":
            self._add(
                "MCP_CWD_UNSAFE",
                self._server_title(server, "working directory could not be checked safely"),
                "The configured cwd is not a local fixed-volume normal directory.",
                severity=Severity.WARNING,
                status="skipped",
                certainty=Certainty.UNVERIFIED,
                causes=[
                    "The cwd uses a remote path, a reparse point, or another unsupported location."
                ],
                impact="The server working directory could not be checked.",
                repair=["Use a normal directory on a local fixed volume and rescan."],
                docs_url=docs,
            )

    def _emit_venv_invalid(self, server: _Server, interpreter: str, docs: str) -> None:
        self._add(
            "MCP_VENV_INVALID",
            self._server_title(server, "virtual environment looks incomplete"),
            "The interpreter path looks like a virtual environment, but pyvenv.cfg is missing next to it.",
            severity=Severity.WARNING,
            status="found",
            certainty=Certainty.SUSPECTED,
            causes=["The virtual environment may have been moved, copied, or partially deleted."],
            impact="The Python interpreter may fail or use the wrong environment.",
            repair=[
                "Recreate the virtual environment or point the command to a valid interpreter."
            ],
            docs_url=MCP_DOCS_PYTHON_VENV,
            install_location=redact_text(interpreter),
        )

    def _emit_missing_env_refs(
        self, server: _Server, refs: list[tuple[str, bool]], docs: str
    ) -> bool:
        missing = sorted(
            {name for name, has_default in refs if not has_default and name not in os.environ}
        )
        if missing:
            self._emit_env_missing(server, missing, docs)
            return True
        return False

    def _emit_env_missing(self, server: _Server, names: list[str], docs: str) -> None:
        shown = ", ".join(names[:_MAX_MISSING_ENV_REPORT])
        if len(names) > _MAX_MISSING_ENV_REPORT:
            shown += f" and {len(names) - _MAX_MISSING_ENV_REPORT} more"
        self._add(
            "MCP_ENV_VAR_MISSING",
            self._server_title(server, "references unset environment variable(s)"),
            f"Referenced environment variable(s) are not set in the current process: {shown}. Values were not read or displayed.",
            severity=Severity.WARNING,
            status="found",
            certainty=Certainty.SUSPECTED,
            causes=[
                "The variable is not set in the current process; the MCP client may launch the server with a different environment."
            ],
            impact="The server may fail to start or authenticate.",
            repair=[
                "Set the referenced variable in the client's environment or use a local default; never paste secrets into shared reports."
            ],
            docs_url=docs,
        )


def _location(line: int | None, column: int | None) -> str:
    if line is None:
        return ""
    return f" at line {line}" + (f", column {column}" if column is not None else "")


def inspect_mcp_configs(project_root: str | None = None) -> list[DiagnosticResult]:
    """Inspect fixed Codex and Claude Code MCP configuration scopes."""
    builder = _Builder(project_root)
    return builder.run()
