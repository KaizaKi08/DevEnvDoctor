# ruff: noqa: E501
"""Create synthetic demo configs and real GUI screenshots for the README.

The screenshots are produced by the real PySide6 MainWindow from a synthetic
report. The MCP findings come from the real collector reading the synthetic
configs below; the tool findings use the real command-result mapping with
synthetic probe outcomes. No real user path or credential is used.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from dev_env_doctor.collectors import mcp_config
from dev_env_doctor.collectors.commands import CommandProbeResult, ProbeStatus
from dev_env_doctor.core import runner
from dev_env_doctor.core.models import ProcessCleanupStatus, ScanReport
from dev_env_doctor.gui.main_window import MainWindow

REPO = Path(__file__).resolve().parents[1]
DEMO_ROOT = Path(r"D:\DevEnvDoctorDemo")
PROFILE = DEMO_ROOT / "profile"
PROJECT = DEMO_ROOT / "project"
SHOTS = REPO / "docs" / "screenshots"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _toml_server(name: str, command: str, **fields) -> str:
    lines = [f"[mcp_servers.{name}]", f"command = {json.dumps(command)}"]
    for key, value in fields.items():
        if isinstance(value, str):
            lines.append(f"{key} = {json.dumps(value)}")
        elif isinstance(value, bool):
            lines.append(f"{key} = {'true' if value else 'false'}")
        elif isinstance(value, list):
            lines.append(f"{key} = [" + ", ".join(json.dumps(item) for item in value) + "]")
        elif isinstance(value, dict):
            lines.append(
                f"{key} = {{ "
                + ", ".join(f"{k} = {json.dumps(v)}" for k, v in value.items())
                + " }"
            )
    return "\n".join(lines) + "\n"


def _build_demo_files() -> None:
    PROFILE.mkdir(parents=True, exist_ok=True)
    PROJECT.mkdir(parents=True, exist_ok=True)
    fake_venv = PROJECT / ".venv" / "Scripts" / "python.exe"
    fake_venv.parent.mkdir(parents=True, exist_ok=True)
    fake_venv.write_bytes(b"demo placeholder, never executed")
    _write(
        PROFILE / ".codex" / "config.toml",
        _toml_server("docs", "python", args=["-m", "demo_docs_server"])
        + _toml_server("remote", "https://example.invalid/mcp")
        + _toml_server("broken", str(DEMO_ROOT / "missing" / "server.exe"))
        + _toml_server("disabled", "python", args=["-m", "demo_disabled"], enabled=False)
        + _toml_server("old-python", str(fake_venv))
        + _toml_server(
            "remote-auth",
            "https://example.invalid/private-mcp",
            env_http_headers={"Authorization": "DEMO_MCP_TOKEN"},
        ),
    )
    _write(
        PROJECT / ".codex" / "config.toml",
        _toml_server("project-docs", "python", args=["-m", "project_docs_server"]),
    )
    _write(
        PROFILE / ".claude.json",
        json.dumps(
            {
                "mcpServers": {
                    "claude-docs": {"command": "python", "args": ["-m", "claude_docs"]},
                    "claude-remote": {
                        "type": "http",
                        "url": "https://example.invalid/claude-mcp",
                        "headers": {"Authorization": "Bearer DEMO_TOKEN"},
                    },
                },
                "projects": {
                    str(PROJECT): {
                        "mcpServers": {
                            "local-docs": {
                                "command": "python",
                                "args": ["-m", "local_docs"],
                            }
                        },
                        "disabledMcpServers": ["claude-remote"],
                    }
                },
            }
        ),
    )
    _write(
        PROFILE / ".claude" / "settings.json",
        json.dumps(
            {
                "disabledMcpjsonServers": ["project-off"],
                "enabledMcpjsonServers": ["project-docs"],
                "enableAllProjectMcpServers": False,
            }
        ),
    )
    _write(
        PROJECT / ".mcp.json",
        json.dumps(
            {
                "mcpServers": {
                    "project-docs": {"command": "python", "args": ["-m", "project_docs"]},
                    "project-off": {"command": "python", "args": ["-m", "project_off"]},
                    "project-npx": {"command": "npx", "args": ["-y", "@example/docs-mcp"]},
                }
            }
        ),
    )


def _build_report() -> ScanReport:
    diagnostics = []
    probes = [
        ("python", ProbeStatus.VERIFIED, "3.13.9"),
        ("git", ProbeStatus.VERIFIED, "2.53.0.windows.3"),
        ("node", ProbeStatus.FOUND_UNVERIFIED, None),
        ("npm", ProbeStatus.MISSING, None),
        ("npx", ProbeStatus.MISSING, None),
        ("codex", ProbeStatus.FOUND_UNVERIFIED, None),
        ("claude", ProbeStatus.FOUND_UNVERIFIED, None),
        ("uv", ProbeStatus.MISSING, None),
        ("uvx", ProbeStatus.MISSING, None),
    ]
    for tool, status, version in probes:
        result = CommandProbeResult(
            tool=tool,
            status=status,
            version=version,
            cleanup_status=(
                ProcessCleanupStatus.CONFIRMED
                if status is ProbeStatus.VERIFIED
                else ProcessCleanupStatus.NOT_STARTED
            ),
        )
        diagnostics.append(runner._map_probe_result(tool, result))
    with _profile_patch():
        diagnostics.extend(mcp_config.inspect_mcp_configs(str(PROJECT)))
    return ScanReport(diagnostics=diagnostics)


class _profile_patch:
    def __enter__(self):
        self._original = mcp_config.user_profile_folder
        mcp_config.user_profile_folder = lambda: str(PROFILE)
        return self

    def __exit__(self, *_args):
        mcp_config.user_profile_folder = self._original


def _select_rule(window: MainWindow, rule_id: str) -> bool:
    for index in range(window._result_list.count()):
        item = window._result_list.item(index)
        diagnostic = item.data(Qt.ItemDataRole.UserRole)
        if diagnostic is not None and getattr(diagnostic, "rule_id", None) == rule_id:
            window._result_list.setCurrentItem(item)
            window._result_list.scrollToItem(item)
            return True
    return False


def _set_language(window: MainWindow, language: str) -> None:
    window._language_combo.setCurrentIndex(window._language_combo.findData(language))


def _set_category(window: MainWindow, category: str | None) -> None:
    window._category_combo.setCurrentIndex(window._category_combo.findData(category))


def _grab(window: MainWindow, name: str) -> Path:
    QApplication.processEvents()
    QTest.qWait(80)
    QApplication.processEvents()
    path = SHOTS / name
    window.grab().save(str(path))
    return path


def main() -> None:
    _build_demo_files()
    SHOTS.mkdir(parents=True, exist_ok=True)
    application = QApplication.instance() or QApplication(["dev-env-doctor-demo"])
    window = MainWindow()
    application.processEvents()
    window.resize(1280, 900)
    window._project_root = str(PROJECT)
    window._update_project_label()
    window.show()
    window._on_scan_succeeded(_build_report())
    _set_language(window, "en")
    _select_rule(window, "COMMAND_VERSION")
    window._result_list.scrollToTop()
    QApplication.processEvents()
    _grab(window, "dashboard-en.png")

    _set_category(window, "mcp")
    window._issues_only_checkbox.setChecked(True)
    _select_rule(window, "MCP_COMMAND_PATH_MISSING")
    QApplication.processEvents()
    _grab(window, "mcp-details-en.png")

    _set_language(window, "zh")
    _select_rule(window, "MCP_COMMAND_PATH_MISSING")
    QApplication.processEvents()
    _grab(window, "mcp-details-zh.png")

    _set_category(window, None)
    window._issues_only_checkbox.setChecked(False)
    _set_language(window, "zh")
    _select_rule(window, "COMMAND_VERSION")
    window._result_list.scrollToTop()
    QApplication.processEvents()
    _grab(window, "dashboard-zh.png")

    _set_language(window, "en")
    _set_category(window, None)
    window._issues_only_checkbox.setChecked(False)
    _select_rule(window, "COMMAND_VERSION")
    window._result_list.scrollToTop()
    QApplication.processEvents()
    frames = [
        _grab(window, "_frame-1.png"),
    ]
    _set_category(window, "mcp")
    _set_language(window, "en")
    frames.append(_grab(window, "_frame-2.png"))
    window._issues_only_checkbox.setChecked(True)
    _select_rule(window, "MCP_COMMAND_PATH_MISSING")
    frames.append(_grab(window, "_frame-3.png"))
    _set_language(window, "zh")
    frames.append(_grab(window, "_frame-4.png"))
    window.close()

    try:
        from PIL import Image
    except ImportError:
        print("Pillow is not installed; GIF skipped. Screenshots are complete.")
    else:
        images = [
            Image.open(frame).convert("P", palette=Image.ADAPTIVE, colors=128) for frame in frames
        ]
        width = 1000
        resized = []
        for image in images:
            height = round(image.height * width / image.width)
            resized.append(image.resize((width, height)))
        resized[0].save(
            SHOTS / "demo.gif",
            save_all=True,
            append_images=resized[1:],
            duration=[1400, 1200, 1900, 1600],
            loop=0,
            optimize=True,
        )
        for frame in frames:
            frame.unlink()
    print("Screenshots written to", SHOTS)


if __name__ == "__main__":
    main()
