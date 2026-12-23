"""Synthetic launch snapshots and native API failure paths; no real tools."""

import hashlib
import io
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from dev_env_doctor.collectors import commands
from dev_env_doctor.collectors import execution_guard as guard


@pytest.fixture
def snapshot_api(monkeypatch):
    monkeypatch.setattr(guard, "_ready", True)
    monkeypatch.setattr(guard, "_kernel", Mock())
    monkeypatch.setattr(guard, "_dll_directory_is_default", lambda kernel: True)
    monkeypatch.setattr(guard, "_system_directory", lambda: r"C:\Windows\System32")
    monkeypatch.setattr(guard, "_is_local_fixed_drive", Mock(return_value=True))
    monkeypatch.setattr(guard, "_query_dos_device", Mock(return_value=r"\Device\HarddiskVolume3"))
    monkeypatch.setattr(guard, "_local_directory_state", Mock(return_value=True))
    monkeypatch.setattr(guard, "current_user_can_modify", Mock(return_value=False))
    monkeypatch.setattr(guard, "_ancestor_can_modify", guard.current_user_can_modify)
    monkeypatch.setattr(
        guard,
        "_identity",
        Mock(
            side_effect=lambda p, **k: (42, hashlib.md5(p.encode(), usedforsecurity=False).digest())
        ),
    )
    monkeypatch.setattr(
        guard,
        "_lstat",
        Mock(
            return_value=SimpleNamespace(
                st_mode=1, st_size=10, st_mtime_ns=20, st_ctime_ns=30, st_file_attributes=0
            )
        ),
    )


@pytest.mark.parametrize("path", [r"C:\Program Files\Git\git.exe", r"C:\程序\Python\python.exe"])
def test_snapshot_rechecks_unchanged_identity_metadata_and_ancestors(snapshot_api, path):
    initial = guard.prepare_launch(path)
    assert guard.verify_launch(initial)
    assert initial.cwd == r"C:\Windows\System32"
    assert any(c.args[0] == "C:\\" for c in guard.current_user_can_modify.call_args_list)


@pytest.mark.parametrize(
    "failure",
    [
        "volume",
        "mapping",
        "identity",
        "permission",
        "unknown_permission",
        "metadata",
        "reparse",
        "dll",
        "cwd",
    ],
)
def test_changed_or_unknown_launch_state_denies(snapshot_api, monkeypatch, failure):
    initial = guard.prepare_launch(r"C:\Program Files\Git\git.exe")
    if failure == "volume":
        guard._is_local_fixed_drive.return_value = False
    elif failure == "mapping":
        guard._query_dos_device.return_value = r"\Device\HarddiskVolume4"
    elif failure == "identity":
        guard._identity.side_effect = None
        guard._identity.return_value = (99, b"different")
    elif failure in {"permission", "unknown_permission"}:
        guard.current_user_can_modify.return_value = True if failure == "permission" else None
    elif failure == "metadata":
        guard._lstat.return_value.st_mtime_ns += 1
    elif failure == "reparse":
        guard._local_directory_state.return_value = None
    elif failure == "dll":
        monkeypatch.setattr(guard, "_dll_directory_is_default", lambda kernel: False)
    else:
        monkeypatch.setattr(guard, "_system_directory", lambda: r"C:\Other")
    assert not guard.verify_launch(initial)


@pytest.mark.parametrize(
    "path", [r"\\server\share\x.exe", r"\\?\UNC\server\share\x.exe", "relative.exe", "X:\\x.exe"]
)
def test_volume_gate_precedes_all_metadata(snapshot_api, path):
    guard._is_local_fixed_drive.return_value = False
    with pytest.raises(OSError):
        guard.prepare_launch(path)
    guard._lstat.assert_not_called()
    guard._identity.assert_not_called()
    guard.current_user_can_modify.assert_not_called()


@pytest.mark.parametrize(
    "failure", [None, "open", "type", "tag", "directory", "reparse", "id", "close"]
)
def test_native_identity_validates_and_closes(monkeypatch, failure):
    def info(handle, kind, target, size):
        if kind == 9:
            target._obj.attributes = (
                0x400 if failure == "reparse" else 0x10 if failure == "directory" else 0
            )
        else:
            target._obj.volume = 17
            target._obj.identity[0] = 7
        return failure != ("tag" if kind == 9 else "id")

    kernel = SimpleNamespace(
        CreateFileW=Mock(return_value=0 if failure == "open" else 123),
        CloseHandle=Mock(return_value=failure != "close"),
        GetFileType=Mock(return_value=0 if failure == "type" else 1),
        GetFileInformationByHandleEx=Mock(side_effect=info),
    )
    monkeypatch.setattr(guard, "_kernel", lambda: kernel)
    if failure is None:
        assert guard._identity(r"C:\Trusted\x.exe", directory=False) == (17, b"\x07" + b"\0" * 15)
    else:
        with pytest.raises(OSError):
            guard._identity(r"C:\Trusted\x.exe", directory=False)
    assert kernel.CloseHandle.call_count == (0 if failure == "open" else 1)
    assert kernel.CreateFileW.call_args.args[2] == 7  # No protection-handle architecture B.


@pytest.mark.parametrize("succeeded", [True, False])
def test_worker_reset_is_once_null_checked_and_fail_closed(monkeypatch, succeeded):
    kernel = SimpleNamespace(SetDllDirectoryW=Mock(return_value=succeeded))
    monkeypatch.setattr(guard, "_attempted", False)
    monkeypatch.setattr(guard, "_ready", False)
    monkeypatch.setattr(guard.os, "name", "nt")
    monkeypatch.setattr(guard.sys, "frozen", False, raising=False)
    monkeypatch.setattr(guard.sys, "modules", {})
    monkeypatch.setattr(guard.threading, "active_count", lambda: 1)
    monkeypatch.setattr(guard, "_kernel", lambda: kernel)
    monkeypatch.setattr(guard, "_dll_directory_is_default", lambda kernel: True)
    assert guard.initialize_worker_dll_search() is succeeded
    assert guard.initialize_worker_dll_search() is succeeded
    kernel.SetDllDirectoryW.assert_called_once_with(None)
    if not succeeded:
        with pytest.raises(OSError):
            guard.prepare_launch(r"C:\Trusted\python.exe")


@pytest.mark.parametrize("gui,threads", [(True, 1), (False, 2)])
def test_gui_or_concurrent_initialization_never_mutates_dll_state(monkeypatch, gui, threads):
    monkeypatch.setattr(guard, "_attempted", False)
    monkeypatch.setattr(guard.sys, "modules", {"PySide6": object()} if gui else {})
    monkeypatch.setattr(guard.threading, "active_count", lambda: threads)
    kernel = Mock()
    monkeypatch.setattr(guard, "_kernel", kernel)
    assert not guard.initialize_worker_dll_search()
    kernel.assert_not_called()


@pytest.mark.parametrize(
    "tool,output",
    [("python", b"Python 3.13.9"), ("git", b"git version 2.53.0"), ("node", b"v22.1.0")],
)
@pytest.mark.parametrize("failure", [None, "prepare", "verify"])
def test_probe_launch_guards_and_cwd(monkeypatch, tool, output, failure):
    monkeypatch.setattr(
        commands, "find_local_executable", lambda _: rf"C:\Program Files\工具\{tool}.exe"
    )
    monkeypatch.setattr(commands, "is_trusted_executable", Mock(return_value=True))
    prepare = Mock(return_value=SimpleNamespace(cwd=r"C:\Windows\System32"))
    if failure == "prepare":
        prepare.side_effect = OSError("synthetic")
    monkeypatch.setattr(commands, "prepare_launch", prepare)
    monkeypatch.setattr(commands, "verify_launch", Mock(return_value=failure != "verify"))
    monkeypatch.setattr(
        commands, "build_tool_environment", lambda _: {"PATH": r"C:\Windows\System32"}
    )
    process = SimpleNamespace(
        stdout=io.BytesIO(output),
        stderr=io.BytesIO(),
        poll=Mock(return_value=0),
        wait=Mock(return_value=0),
        kill=Mock(),
    )
    popen = Mock(return_value=process)
    monkeypatch.setattr(commands.subprocess, "Popen", popen)
    result = commands.probe_tool(tool)
    if failure:
        assert result.status is commands.ProbeStatus.FOUND_UNVERIFIED
        popen.assert_not_called()
    else:
        assert result.status is commands.ProbeStatus.VERIFIED
        assert popen.call_args.kwargs["cwd"] == r"C:\Windows\System32"
        assert popen.call_args.kwargs["shell"] is False
        assert set(popen.call_args.kwargs["env"]) == {"PATH"}
        assert commands.is_trusted_executable.call_count == 2


@pytest.mark.parametrize(
    "tool,suffix", [("npm", s) for s in ("exe", "com", "cmd", "bat")] + [("codex", "exe")]
)
def test_lookup_only_never_reaches_launch_guard(monkeypatch, tool, suffix):
    monkeypatch.setattr(commands, "find_local_executable", lambda _: rf"C:\Tools\{tool}.{suffix}")
    launch = Mock(side_effect=AssertionError("Lookup only"))
    monkeypatch.setattr(commands, "prepare_launch", launch)
    monkeypatch.setattr(commands.subprocess, "Popen", launch)
    assert commands.probe_tool(tool).status is commands.ProbeStatus.FOUND_UNVERIFIED
    launch.assert_not_called()


@pytest.mark.parametrize(
    "value,count",
    [
        (r"C:\Windows\System32", 20),
        (r"C:\系统 空间", 8),
        (r"\\server\share", 14),
        ("", 0),
        ("", 32768),
    ],
)
def test_system_cwd_comes_from_checked_windows_api(monkeypatch, value, count):
    def get(buffer, size):
        buffer.value = value
        return count

    kernel = SimpleNamespace(GetSystemDirectoryW=Mock(side_effect=get))
    monkeypatch.setattr(guard, "_kernel", lambda: kernel)
    if count in (0, 32768) or value.startswith("\\\\"):
        with pytest.raises(OSError):
            guard._system_directory()
    else:
        assert guard._system_directory() == value


def test_frozen_cookie_preserves_native_dependency_search_without_parent_reset(monkeypatch):
    from dev_env_doctor.core import frozen_runtime_environment as frozen

    events = []
    kernel = SimpleNamespace(
        SetDllDirectoryW=Mock(side_effect=lambda value: events.append(("reset", value)) or True)
    )
    monkeypatch.setattr(guard, "_attempted", False)
    monkeypatch.setattr(guard, "_ready", False)
    monkeypatch.setattr(guard.sys, "frozen", True, raising=False)
    monkeypatch.setattr(guard.sys, "executable", r"C:\Lab\DevEnvDoctorWorker.exe")
    monkeypatch.setattr(guard.sys, "_MEIPASS", r"C:\Lab\_internal", raising=False)
    monkeypatch.setattr(guard.sys, "modules", {})
    monkeypatch.setattr(guard.threading, "active_count", lambda: 1)
    monkeypatch.setattr(guard, "_local_directory_state", lambda path: True)
    monkeypatch.setattr(guard, "_kernel", lambda: kernel)
    monkeypatch.setattr(frozen, "_main_module_path", lambda k: r"C:\Lab\DevEnvDoctorWorker.exe")
    monkeypatch.setattr(frozen, "_verify_exe_identity", lambda *a: events.append("identity"))
    cookie = object()
    monkeypatch.setattr(guard, "_dll_cookie", None)
    monkeypatch.setattr(
        guard.os, "add_dll_directory", lambda path: events.append(("cookie", path)) or cookie
    )
    monkeypatch.setattr(guard, "_dll_directory_is_default", lambda k: True)
    assert guard.initialize_worker_dll_search()
    assert guard._dll_cookie is cookie
    assert events == ["identity", ("cookie", r"C:\Lab\_internal"), ("reset", None)]


def test_worker_entry_initializes_before_protocol_execution(monkeypatch):
    from dev_env_doctor.core import scan_worker_entry as entry

    events = []
    monkeypatch.setattr(
        entry, "initialize_worker_dll_search", lambda: events.append("isolation") or False
    )
    monkeypatch.setattr(entry, "run_worker", lambda *a, **kw: events.append("protocol") or 0)
    assert (
        entry.main(
            [
                "--session",
                "a" * 32,
                "--read-handle",
                "1",
                "--write-handle",
                "2",
                "--mode",
                "full_scan",
            ]
        )
        == 0
    )
    assert events == ["isolation", "protocol"]


@pytest.mark.parametrize(
    "value,error,expected", [("", 0, True), (r"C:\Bundle", 0, False), ("", 5, False)]
)
def test_dll_directory_queries_bounded_content_not_sizing_result(value, error, expected):
    import ctypes

    def get(size, buffer):
        assert size == 32768 and buffer is not None
        buffer.value = value
        ctypes.set_last_error(error)
        return len(value)

    kernel = SimpleNamespace(GetDllDirectoryW=Mock(side_effect=get))
    assert guard._dll_directory_is_default(kernel) is expected
