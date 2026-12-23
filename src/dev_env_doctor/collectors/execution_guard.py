"""Supplemental, fail-closed launch snapshots; not an atomic execution guarantee."""

import ctypes
import ntpath
import os
import sys
import threading
from ctypes import wintypes
from dataclasses import dataclass

from dev_env_doctor.collectors.environment import (
    _LOCAL_VOLUME,
    _is_local_fixed_drive,
    _lexical_directory,
    _local_directory_state,
    _lstat,
    _query_dos_device,
)
from dev_env_doctor.collectors.windows_permissions import _NativeAccess, current_user_can_modify

_attempted = False
_ready = False
_dll_cookie = None
# At a volume root, creating a NEW unrelated child is not permission to
# replace an existing protected Windows/Program Files entry. Keep deletion,
# delete-child, EA/attribute, ownership and DACL mutations in this extra gate.
# All original SEC-001 checks for the trusted root and its descendants remain.
_ROOT_ENTRY_MUTATION_RIGHTS = 0x000D0150


class _RootEntryAccess(_NativeAccess):
    def _granted_access(self, descriptor, token):
        return super()._granted_access(descriptor, token) & _ROOT_ENTRY_MUTATION_RIGHTS


def _ancestor_can_modify(path: str) -> bool | None:
    if ntpath.dirname(path) != path:
        return current_user_can_modify(path)
    try:
        # The caller has already walked/gated this fixed volume. Preserve the
        # reviewed DACL, deny ACE, both-token, privilege and cleanup machinery.
        if _local_directory_state(path) is not True:
            return None
        return _RootEntryAccess().can_modify(path)
    except Exception:
        return None


def _kernel():
    return ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)


def _bind(kernel, name, args, result):
    function = getattr(kernel, name)
    function.argtypes = args
    function.restype = result
    return function


def _dll_directory_is_default(kernel) -> bool:
    get = _bind(kernel, "GetDllDirectoryW", (wintypes.DWORD, wintypes.LPWSTR), wintypes.DWORD)
    buffer = ctypes.create_unicode_buffer(32768)
    ctypes.set_last_error(0)
    # A sizing query (0, NULL) returns 1 even for an empty path on Windows.
    # Read the bounded buffer; never confuse required capacity with path length.
    return get(len(buffer), buffer) == 0 and not buffer.value and ctypes.get_last_error() == 0


def initialize_worker_dll_search() -> bool:
    """Called once by the standalone Worker, before IPC helpers or probes.

    Keep Python extension dependencies available through a process-local DLL
    directory cookie; unlike SetDllDirectory this is not a child search path.
    Never switch/restore this state around individual launches or in the GUI.
    Frozen lazy imports and actual child DLL origins still require D4 evidence.
    """
    global _attempted, _ready, _dll_cookie
    if _attempted:
        return _ready
    _attempted = True
    try:
        if os.name != "nt" or threading.active_count() != 1:
            return False
        if any(name.startswith(("PySide6", "shiboken6")) for name in sys.modules):
            return False
        if getattr(sys, "frozen", False):
            from dev_env_doctor.core.frozen_runtime_environment import (
                _absolute_local_syntax,
                _main_module_path,
                _verify_exe_identity,
            )

            executable = _absolute_local_syntax(sys.executable)
            home = _absolute_local_syntax(getattr(sys, "_MEIPASS", None))
            kernel = _kernel()
            module = _main_module_path(kernel)
            if (
                ntpath.basename(executable).lower() != "devenvdoctorworker.exe"
                or ntpath.normcase(module) != ntpath.normcase(executable)
                or ntpath.normcase(home)
                != ntpath.normcase(ntpath.join(ntpath.dirname(executable), "_internal"))
                or _local_directory_state(home) is not True
            ):
                return False
            _verify_exe_identity(kernel, (executable, module, executable))
            _dll_cookie = os.add_dll_directory(home)
        kernel = _kernel()
        reset = _bind(kernel, "SetDllDirectoryW", (wintypes.LPCWSTR,), wintypes.BOOL)
        if not reset(None) or not _dll_directory_is_default(kernel):
            return False
        _ready = True
        return True
    except Exception:
        return False


class _FileId(ctypes.Structure):
    _fields_ = [("volume", ctypes.c_uint64), ("identity", ctypes.c_ubyte * 16)]


class _Tag(ctypes.Structure):
    _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]


def _identity(path: str, *, directory: bool) -> tuple[int, bytes]:
    kernel = _kernel()
    open_file = _bind(
        kernel,
        "CreateFileW",
        (
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ),
        wintypes.HANDLE,
    )
    close = _bind(kernel, "CloseHandle", (wintypes.HANDLE,), wintypes.BOOL)
    info = _bind(
        kernel,
        "GetFileInformationByHandleEx",
        (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD),
        wintypes.BOOL,
    )
    file_type = _bind(kernel, "GetFileType", (wintypes.HANDLE,), wintypes.DWORD)
    handle = open_file(path, 0x80, 7, None, 3, 0x02200000, None)
    if handle in (None, 0, -1, ctypes.c_void_p(-1).value):
        raise OSError("Launch identity unavailable.")
    try:
        tag, identity = _Tag(), _FileId()
        if (
            file_type(handle) != 1
            or not info(handle, 9, ctypes.byref(tag), ctypes.sizeof(tag))
            or tag.attributes & 0x400
            or bool(tag.attributes & 0x10) != directory
            or not info(handle, 18, ctypes.byref(identity), ctypes.sizeof(identity))
            or not any(identity.identity)
        ):
            raise OSError("Launch identity unavailable.")
        result = identity.volume, bytes(identity.identity)
    finally:
        if not close(handle):
            raise OSError("Launch identity cleanup unconfirmed.")
    return result


def _snapshot(path: str, *, directory: bool = False) -> tuple:
    normalized = _lexical_directory(path)
    if normalized is None or not _is_local_fixed_drive(normalized[:2]):
        raise OSError("Launch volume unavailable.")
    mapping = _query_dos_device(normalized[:2])
    if not isinstance(mapping, str) or _LOCAL_VOLUME.fullmatch(mapping) is None:
        raise OSError("Launch volume unavailable.")
    parent = normalized if directory else ntpath.dirname(normalized)
    if _local_directory_state(parent) is not True:
        raise OSError("Launch path unavailable.")
    paths = [normalized]
    current = ntpath.dirname(normalized)
    while current != ntpath.dirname(current):
        if current not in paths:
            paths.append(current)
        current = ntpath.dirname(current)
    if current not in paths:
        paths.append(current)
    records = []
    for index, item in enumerate(paths):
        if _ancestor_can_modify(item) is not False:
            raise OSError("Launch permissions unavailable.")
        identity = _identity(item, directory=directory or index != 0)
        details = _lstat(item)
        records.append(
            (
                identity,
                details.st_mode,
                details.st_size,
                details.st_mtime_ns,
                details.st_ctime_ns,
                getattr(details, "st_file_attributes", None),
            )
        )
        if identity[0] != records[0][0][0]:
            raise OSError("Launch volume identity changed.")
    if not _is_local_fixed_drive(normalized[:2]) or _query_dos_device(normalized[:2]) != mapping:
        raise OSError("Launch volume changed.")
    return mapping, tuple(records)


def _system_directory() -> str:
    get = _bind(_kernel(), "GetSystemDirectoryW", (wintypes.LPWSTR, wintypes.UINT), wintypes.UINT)
    buffer = ctypes.create_unicode_buffer(32768)
    if not 0 < get(buffer, len(buffer)) < len(buffer):
        raise OSError("System directory unavailable.")
    normalized = _lexical_directory(buffer.value)
    if normalized is None:
        raise OSError("System directory unavailable.")
    return normalized


@dataclass(frozen=True)
class LaunchSnapshot:
    executable: str
    cwd: str
    executable_state: tuple
    cwd_state: tuple


def prepare_launch(executable: str) -> LaunchSnapshot:
    try:
        if not _ready or not _dll_directory_is_default(_kernel()):
            raise OSError()
        cwd = _system_directory()
        return LaunchSnapshot(
            executable, cwd, _snapshot(executable), _snapshot(cwd, directory=True)
        )
    except Exception:
        raise OSError("Launch safety could not be verified.") from None


def verify_launch(snapshot: LaunchSnapshot) -> bool:
    """Point-in-time supplemental check. Handles are NOT held through Popen."""
    try:
        return (
            _ready
            and _dll_directory_is_default(_kernel())
            and (prepare_launch(snapshot.executable) == snapshot)
        )
    except Exception:
        return False
