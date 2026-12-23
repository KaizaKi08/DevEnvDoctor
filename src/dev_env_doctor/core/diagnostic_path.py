"""Parent diagnostic input captured before frozen Qt mutates the process PATH."""

import os
import sys

from dev_env_doctor.core.scan_protocol import ProtocolError, validate_path_snapshot

_captured = False
_snapshot: str | None = None


def capture_before_qt() -> None:
    """Called only by the GUI's fixed PyInstaller runtime hook; never restore PATH."""
    global _captured, _snapshot
    if _captured:
        return
    _captured = True
    if getattr(sys, "frozen", False) is not True or any(
        name == "PySide6" or name.startswith("PySide6.") for name in sys.modules
    ):
        return
    try:
        _snapshot = validate_path_snapshot(os.environ.get("PATH", ""))
    except Exception:
        _snapshot = None


def scan_path_snapshot() -> str:
    """No frozen fallback to toolkit PATH; ordinary Python retains per-scan capture."""
    if getattr(sys, "frozen", False):
        if not _captured or _snapshot is None:
            raise ProtocolError()
        return validate_path_snapshot(_snapshot)
    return validate_path_snapshot(os.environ.get("PATH", ""))
