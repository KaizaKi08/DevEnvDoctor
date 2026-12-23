"""Synthetic pre-Qt capture: preserve limits without trusting toolkit PATH edits."""

import importlib
import sys

import pytest

from dev_env_doctor.core.scan_protocol import ProtocolError


def fresh(monkeypatch, value):
    from dev_env_doctor.core import diagnostic_path

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setenv("PATH", value)
    for name in tuple(sys.modules):
        if name == "PySide6" or name.startswith("PySide6."):
            monkeypatch.delitem(sys.modules, name)
    return importlib.reload(diagnostic_path)


@pytest.mark.parametrize("value", ["", ";" * 127, r"C:\合成 tools;D:\测试"])
def test_pre_qt_capture_preserves_original_input_and_environment(monkeypatch, value):
    module = fresh(monkeypatch, value)
    module.capture_before_qt()
    monkeypatch.setenv("PATH", r"D:\SyntheticCandidate\_internal;" + value)
    assert module.scan_path_snapshot() == value
    assert module.os.environ["PATH"].startswith(r"D:\SyntheticCandidate\_internal;")
    module.capture_before_qt()
    assert module.scan_path_snapshot() == value


@pytest.mark.parametrize("value", [";" * 128, "X" * 4097, "bad\npath"])
def test_invalid_original_path_cannot_fall_back_to_later_valid_path(monkeypatch, value):
    module = fresh(monkeypatch, value)
    module.capture_before_qt()
    monkeypatch.setenv("PATH", r"C:\Windows")
    with pytest.raises(ProtocolError):
        module.scan_path_snapshot()


def test_frozen_missing_hook_fails_closed(monkeypatch):
    module = fresh(monkeypatch, r"C:\Windows")
    with pytest.raises(ProtocolError):
        module.scan_path_snapshot()


def test_source_process_keeps_current_path_behavior(monkeypatch):
    module = fresh(monkeypatch, "")
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.setenv("PATH", r"C:\Synthetic")
    assert module.scan_path_snapshot() == r"C:\Synthetic"


def test_capture_after_qt_import_is_rejected(monkeypatch):
    module = fresh(monkeypatch, r"C:\Windows")
    monkeypatch.setitem(sys.modules, "PySide6.synthetic_canary", object())
    module.capture_before_qt()
    with pytest.raises(ProtocolError):
        module.scan_path_snapshot()
