import json
import os
import socket
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

from dev_env_doctor.collectors import mcp_config
from dev_env_doctor.core.models import (
    Certainty,
    DiagnosticCategory,
    ScanReport,
    Severity,
)
from dev_env_doctor.core.rules.mcp_rules import MCP_DOCS_URLS, MCP_RULE_EVIDENCE
from dev_env_doctor.reports.html_report import render_html_report
from dev_env_doctor.reports.json_report import render_json_report


@pytest.fixture(scope="module")
def qapp():
    application = QApplication.instance()
    if application is None:
        application = QApplication(["dev-env-doctor-tests"])
    return application


def _codes(diagnostics):
    return {diagnostic.rule_id for diagnostic in diagnostics}


def _run(profile: Path, project: Path, monkeypatch):
    monkeypatch.setattr(mcp_config, "user_profile_folder", lambda: str(profile))
    return mcp_config.inspect_mcp_configs(str(project))


def _profile_project(tmp_path: Path):
    profile = tmp_path / "profile"
    project = tmp_path / "project"
    (profile / ".codex").mkdir(parents=True)
    (profile / ".claude").mkdir(parents=True)
    (project / ".codex").mkdir(parents=True)
    (project / ".claude").mkdir(parents=True)
    return profile, project


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def _codex_server(name: str, command: str, **fields) -> str:
    lines = [f"[mcp_servers.{name}]\ncommand = {json.dumps(command)}"]
    for key, value in fields.items():
        if isinstance(value, str):
            lines.append(f"{key} = {json.dumps(value)}")
        elif isinstance(value, bool):
            lines.append(f"{key} = {'true' if value else 'false'}")
        elif isinstance(value, list):
            rendered = ", ".join(json.dumps(item) for item in value)
            lines.append(f"{key} = [{rendered}]")
        elif isinstance(value, dict):
            rendered = ", ".join(
                f"{inner_key} = {json.dumps(inner_value)}"
                for inner_key, inner_value in value.items()
            )
            lines.append(f"{key} = {{ {rendered} }}")
    return "\n".join(lines) + "\n"


def test_user_and_project_scopes_parse_without_raw_values(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    secret = "SECRET-RAW-CODEX-VALUE-8142"
    _write(
        profile / ".codex" / "config.toml",
        _codex_server("good", "python", env={"API_KEY": secret}),
    )
    _write(
        project / ".codex" / "config.toml",
        _codex_server("proj", "python", args=["-m", "server"]),
    )
    diagnostics = _run(profile, project, monkeypatch)
    titles = " ".join(item.title for item in diagnostics)
    assert "Codex user MCP config parsed" in titles
    assert "Codex project MCP config parsed" in titles
    assert "MCP_SERVER_OK" in _codes(diagnostics)
    assert secret not in json.dumps([item.model_dump() for item in diagnostics], default=str)
    for item in diagnostics:
        assert item.evidence == [MCP_RULE_EVIDENCE[item.rule_id]]
        if item.docs_url:
            assert item.docs_url in MCP_DOCS_URLS
        assert isinstance(item.category, DiagnosticCategory)
        assert isinstance(item.certainty, Certainty)
        assert isinstance(item.severity, Severity)


def test_claude_user_local_project_and_disabled_settings(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    _write(
        profile / ".claude.json",
        json.dumps(
            {
                "mcpServers": {
                    "user-server": {"command": "python", "args": ["-m", "user"]},
                    "user-disabled": {"command": "python", "args": ["-m", "off"]},
                },
                "projects": {
                    str(project): {
                        "mcpServers": {
                            "local-server": {"command": "python", "args": ["-m", "local"]}
                        },
                        "disabledMcpServers": ["user-disabled"],
                        "history": [{"secret": "DO-NOT-READ"}],
                    }
                },
                "oauthAccount": "DO-NOT-READ",
            }
        ),
    )
    _write(
        project / ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "project-on": {"command": "python", "args": ["-m", "on"]},
                    "project-off": {"command": "python", "args": ["-m", "off"]},
                }
            }
        ),
    )
    _write(
        profile / ".claude" / "settings.json",
        json.dumps({"disabledMcpjsonServers": ["project-off"]}),
    )
    diagnostics = _run(profile, project, monkeypatch)
    titles = " ".join(item.title for item in diagnostics)
    assert "Claude Code local-scope MCP config parsed" in titles
    assert "Claude Code project MCP config parsed" in titles
    assert "Claude Code user MCP server 'user-disabled' is disabled" in titles
    assert "Claude Code project MCP server 'project-off' is disabled" in titles


def test_syntax_and_structure_errors_never_include_raw_content(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    secret = "SECRET-SYNTAX-CONTENT-5190"
    _write(profile / ".claude.json", '{"mcpServers": {"x": {"command": "' + secret)
    _write(profile / ".codex" / "config.toml", 'mcp_servers = ["SECRET-STRUCTURE"')
    _write(project / ".mcp.json", json.dumps({"mcpServers": "not-an-object"}))
    diagnostics = _run(profile, project, monkeypatch)
    assert "CLAUDE_CODE_CONFIG_SYNTAX_ERROR" in _codes(diagnostics)
    assert "MCP_CONFIG_INVALID_STRUCTURE" in _codes(diagnostics)
    assert "MCP_CONFIG_SYNTAX_ERROR" in _codes(diagnostics)
    assert secret not in json.dumps([item.model_dump() for item in diagnostics], default=str)
    assert "SECRET-STRUCTURE" not in json.dumps(
        [item.model_dump() for item in diagnostics], default=str
    )


def test_transport_required_fields_url_type_and_unknown_fields(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    _write(
        profile / ".codex" / "config.toml",
        """
[mcp_servers.none]
args = ["x"]
[mcp_servers.both]
command = "python"
url = "https://example.com/mcp"
[mcp_servers.unknown]
command = "python"
future_field = "legal but unknown"
""",
    )
    _write(
        profile / ".claude.json",
        json.dumps(
            {
                "mcpServers": {
                    "url-no-type": {"url": "https://example.com/mcp"},
                    "http-no-url": {"type": "http", "command": "python"},
                    "sdk": {"type": "sdk", "command": "python"},
                }
            }
        ),
    )
    diagnostics = _run(profile, project, monkeypatch)
    codes = _codes(diagnostics)
    assert "MCP_SERVER_MISSING_REQUIRED" in codes
    assert "MCP_SERVER_CONFLICT" in codes
    assert "MCP_SERVER_UNSUPPORTED_TRANSPORT" in codes
    assert "MCP_SERVER_INVALID_FIELD" not in codes
    unknown = next(
        item for item in diagnostics if "future_field" in item.title or "'unknown'" in item.title
    )
    assert unknown.rule_id == "MCP_SERVER_OK"


def test_command_script_cwd_venv_and_env_checks(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    fake_python = tmp_path / "bin" / "python.exe"
    fake_python.parent.mkdir(parents=True)
    fake_python.write_bytes(b"not executed")
    fake_venv = tmp_path / "venv" / "Scripts" / "python.exe"
    fake_venv.parent.mkdir(parents=True)
    fake_venv.write_bytes(b"not executed")
    missing = tmp_path / "missing"
    monkeypatch.delenv("DEV_ENV_DOCTOR_TEST_MISSING", raising=False)
    _write(
        profile / ".codex" / "config.toml",
        "\n".join(
            [
                _codex_server("badpath", str(missing / "python.exe")).strip(),
                _codex_server(
                    "badscript", str(fake_python), args=[str(missing / "script.py")]
                ).strip(),
                _codex_server("badcwd", str(fake_python), cwd=str(missing)).strip(),
                _codex_server("badvenv", str(fake_venv)).strip(),
                _codex_server(
                    "badenv", str(fake_python), env_vars=["DEV_ENV_DOCTOR_TEST_MISSING"]
                ).strip(),
                _codex_server("badcommand", "dev-env-doctor-no-such-command-xyz").strip(),
            ]
        )
        + "\n",
    )
    diagnostics = _run(profile, project, monkeypatch)
    codes = _codes(diagnostics)
    assert "MCP_COMMAND_PATH_MISSING" in codes
    assert "MCP_SCRIPT_PATH_MISSING" in codes
    assert "MCP_CWD_MISSING" in codes
    assert "MCP_VENV_INVALID" in codes
    assert "MCP_ENV_VAR_MISSING" in codes
    assert "MCP_COMMAND_NOT_FOUND" in codes
    assert "MCP_SERVER_OK" not in codes


def test_relative_script_uses_cwd_and_unresolved_script_is_unverified(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    fake_python = project / "bin" / "python.exe"
    fake_python.parent.mkdir(parents=True)
    fake_python.write_bytes(b"not executed")
    (project / "server.py").write_text("print('demo')\n", encoding="utf-8")
    _write(
        profile / ".codex" / "config.toml",
        _codex_server(
            "with-cwd",
            r".\bin\python.exe",
            cwd=str(project),
            args=["server.py"],
        )
        + _codex_server("without-cwd", "python", args=["server.py"]),
    )
    diagnostics = _run(profile, project, monkeypatch)
    assert "MCP_SCRIPT_PATH_UNVERIFIED" in _codes(diagnostics)
    assert any(item.rule_id == "MCP_SERVER_OK" and "with-cwd" in item.title for item in diagnostics)


def test_no_command_execution_and_no_network(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    marker = tmp_path / "executed.marker"
    command = tmp_path / "should-not-run.cmd"
    command.write_text(f'@echo off\r\n> "{marker}" echo executed\r\n', encoding="utf-8")
    _write(
        profile / ".codex" / "config.toml",
        _codex_server("cmd", str(command))
        + '\n[mcp_servers.remote]\nurl = "https://example.invalid/mcp"\n',
    )

    def fail_network(*_args, **_kwargs):
        raise AssertionError("network access is forbidden")

    monkeypatch.setattr(socket, "create_connection", fail_network)
    diagnostics = _run(profile, project, monkeypatch)
    assert not marker.exists()
    assert "MCP_REMOTE_STATIC_ONLY" in _codes(diagnostics)
    assert "MCP_SERVER_OK" in _codes(diagnostics)


def test_no_recursive_project_scan_and_missing_project(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    nested = project / "nested"
    nested.mkdir()
    _write(nested / ".mcp.json", json.dumps({"mcpServers": {"nested": {"command": "python"}}}))
    diagnostics = _run(profile, project, monkeypatch)
    assert "MCP_CONFIG_MISSING" in _codes(diagnostics)
    assert all("nested" not in item.title for item in diagnostics)

    missing = tmp_path / "does-not-exist"
    missing_diagnostics = _run(profile, missing, monkeypatch)
    assert "MCP_CWD_MISSING" in _codes(missing_diagnostics)


def test_project_root_unsafe_and_duplicate_definitions(tmp_path, monkeypatch):
    profile, project = _profile_project(tmp_path)
    _write(profile / ".codex" / "config.toml", _codex_server("same", "python"))
    _write(
        project / ".codex" / "config.toml",
        _codex_server("same", "python", args=["-m", "server"]),
    )
    diagnostics = _run(profile, project, monkeypatch)
    assert "MCP_CONFLICT_SERVER" in _codes(diagnostics)

    unsafe = _run(profile, Path(r"\\server\share"), monkeypatch)
    assert "MCP_CWD_UNSAFE" in _codes(unsafe)


def test_privacy_boundary_json_html_ipc_and_gui(tmp_path, monkeypatch, qapp):
    profile, project = _profile_project(tmp_path)
    secret = "SECRET-VALUE-7731"
    _write(
        profile / ".codex" / "config.toml",
        """
[mcp_servers.srv]
command = "python"
args = ["--token", "SECRET-VALUE-7731"]
unknown_token = "SECRET-VALUE-7731"
[mcp_servers.missing_environ]
command = "python"
env_vars = ["DEV_ENV_DOCTOR_TEST_MISSING"]
""",
    )
    _write(
        profile / ".claude.json",
        json.dumps(
            {
                "mcpServers": {
                    "remote": {
                        "type": "http",
                        "url": "https://example.com/mcp",
                        "headers": {"Authorization": "Bearer SECRET-VALUE-7731"},
                    }
                },
                "oauthAccount": "SECRET-VALUE-7731",
            }
        ),
    )
    diagnostics = _run(profile, project, monkeypatch)
    report = ScanReport(diagnostics=diagnostics)
    serialized = report.model_dump_json() + render_json_report(report) + render_html_report(report)
    assert secret not in serialized

    from dev_env_doctor.core.scan_protocol import MessageType, decode_frame
    from dev_env_doctor.core.scan_worker_entry import _candidate_payload, _message
    from dev_env_doctor.gui.main_window import MainWindow

    frame = _message(
        "a" * 32, 0, MessageType.RESULT_CANDIDATE, {"report": _candidate_payload(report)}
    )
    assert secret.encode() not in decode_frame(frame)["payload"]["report"].__repr__().encode()

    window = MainWindow()
    try:
        window._on_scan_succeeded(report)
        list_widget = window.findChild(type(window._result_list), "diagnosticListWidget")
        detail_text = []
        for index in range(list_widget.count()):
            list_widget.setCurrentRow(index)
            for label in (
                window._detail_title_label,
                window._detail_summary_label,
                window._detail_category_label,
                window._detail_certainty_label,
                window._detail_suggestion_label,
                window._detail_evidence_label,
                window._detail_causes_label,
                window._detail_impact_label,
                window._detail_repair_label,
                window._detail_location_label,
                window._detail_docs_label,
            ):
                detail_text.append(label.text())
        assert secret not in "\n".join(detail_text)
        for index in range(list_widget.count()):
            assert secret not in list_widget.item(index).text()
    finally:
        window.close()
