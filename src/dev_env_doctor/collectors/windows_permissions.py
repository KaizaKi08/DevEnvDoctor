"""Read-only launch/effective-token permission checks, never write probes.

AccessCheck evaluates the object's owner and DACL, including inherited/deny ACEs
and restricted tokens. Both the launch process token and any impersonating
thread token must be safe. These are point-in-time snapshots, not protection
against later file/token replacement or a proof about other identities.
"""

import ctypes
import ntpath
import os
from contextlib import ExitStack
from ctypes import wintypes

from dev_env_doctor.collectors.environment import _lexical_directory, _local_directory_state

_READ_CONTROL = 0x00020000
_MAXIMUM_ALLOWED = 0x02000000
# Content, append/create, EA, delete-child, attributes, delete, DACL and owner.
_MODIFY_RIGHTS = 0x000D0156
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_ERROR_NO_TOKEN = 1008
_ERROR_INSUFFICIENT_BUFFER = 122
_MAX_PRIVILEGE_BYTES = 65536
# Fixed capabilities that can bypass file protection or substitute a more
# privileged identity. Presence, even disabled, is unsafe: it can be enabled
# later. Ordinary privileges such as SeChangeNotifyPrivilege are not rejected.
_DANGEROUS_PRIVILEGES = (
    "SeRestorePrivilege",
    "SeTakeOwnershipPrivilege",
    "SeDebugPrivilege",
    "SeTcbPrivilege",
    "SeCreateTokenPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeImpersonatePrivilege",
    "SeLoadDriverPrivilege",
)


class _Luid(ctypes.Structure):
    _fields_ = [("low", wintypes.DWORD), ("high", wintypes.LONG)]


class _Privilege(ctypes.Structure):
    _fields_ = [("luid", _Luid), ("attributes", wintypes.DWORD)]


class _TokenPrivileges(ctypes.Structure):
    _fields_ = [("count", wintypes.DWORD), ("entries", _Privilege * 1)]


class _GenericMapping(ctypes.Structure):
    _fields_ = [(name, wintypes.DWORD) for name in ("read", "write", "execute", "all")]


class _AttributeTagInfo(ctypes.Structure):
    _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]


class _AclSizeInfo(ctypes.Structure):
    _fields_ = [(name, wintypes.DWORD) for name in ("count", "used", "free")]


class _AceHeader(ctypes.Structure):
    _fields_ = [("type", wintypes.BYTE), ("flags", wintypes.BYTE), ("size", wintypes.WORD)]


def _bind(library, name, args, result):
    function = getattr(library, name)
    function.argtypes = args
    function.restype = result
    return function


def _is_windows() -> bool:
    return os.name == "nt"


class _NativeAccess:
    def __init__(self) -> None:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
        security = ctypes.WinDLL("advapi32", use_last_error=True, winmode=0x800)
        handle = wintypes.HANDLE
        dword = wintypes.DWORD
        pointer = ctypes.c_void_p
        self.open_file = _bind(
            kernel,
            "CreateFileW",
            (wintypes.LPCWSTR, dword, dword, pointer, dword, dword, handle),
            handle,
        )
        self.close = _bind(kernel, "CloseHandle", (handle,), wintypes.BOOL)
        self.free = _bind(kernel, "LocalFree", (pointer,), pointer)
        self.file_type = _bind(kernel, "GetFileType", (handle,), dword)
        self.file_info = _bind(
            kernel,
            "GetFileInformationByHandleEx",
            (handle, ctypes.c_int, pointer, dword),
            wintypes.BOOL,
        )
        self.current_thread = _bind(kernel, "GetCurrentThread", (), handle)
        self.current_process = _bind(kernel, "GetCurrentProcess", (), handle)
        self.thread_token = _bind(
            security,
            "OpenThreadToken",
            (handle, dword, wintypes.BOOL, ctypes.POINTER(handle)),
            wintypes.BOOL,
        )
        self.process_token = _bind(
            security,
            "OpenProcessToken",
            (handle, dword, ctypes.POINTER(handle)),
            wintypes.BOOL,
        )
        self.duplicate = _bind(
            security,
            "DuplicateToken",
            (handle, ctypes.c_int, ctypes.POINTER(handle)),
            wintypes.BOOL,
        )
        self.token_info = _bind(
            security,
            "GetTokenInformation",
            (handle, ctypes.c_int, pointer, dword, ctypes.POINTER(dword)),
            wintypes.BOOL,
        )
        self.privilege_value = _bind(
            security,
            "LookupPrivilegeValueW",
            (wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_Luid)),
            wintypes.BOOL,
        )
        self.security_info = _bind(
            security,
            "GetSecurityInfo",
            (
                handle,
                ctypes.c_int,
                dword,
                pointer,
                pointer,
                pointer,
                pointer,
                ctypes.POINTER(pointer),
            ),
            dword,
        )
        self.access_check = _bind(
            security,
            "AccessCheck",
            (
                pointer,
                handle,
                dword,
                ctypes.POINTER(_GenericMapping),
                pointer,
                ctypes.POINTER(dword),
                ctypes.POINTER(dword),
                ctypes.POINTER(wintypes.BOOL),
            ),
            wintypes.BOOL,
        )
        self.map_mask = _bind(
            security,
            "MapGenericMask",
            (ctypes.POINTER(dword), ctypes.POINTER(_GenericMapping)),
            None,
        )
        self.get_dacl = _bind(
            security,
            "GetSecurityDescriptorDacl",
            (
                pointer,
                ctypes.POINTER(wintypes.BOOL),
                ctypes.POINTER(pointer),
                ctypes.POINTER(wintypes.BOOL),
            ),
            wintypes.BOOL,
        )
        self.valid_acl = _bind(security, "IsValidAcl", (pointer,), wintypes.BOOL)
        self.acl_info = _bind(
            security, "GetAclInformation", (pointer, pointer, dword, ctypes.c_int), wintypes.BOOL
        )
        self.get_ace = _bind(
            security, "GetAce", (pointer, dword, ctypes.POINTER(pointer)), wintypes.BOOL
        )

    def _close(self, handle: int) -> None:
        if not self.close(handle):
            raise OSError("Permission handle cleanup failed.")

    def _free(self, descriptor: ctypes.c_void_p) -> None:
        if self.free(descriptor):
            raise OSError("Permission descriptor cleanup failed.")

    def _own_handle(self, handle: int, cleanup: ExitStack) -> int:
        if handle in (None, 0, -1, _INVALID_HANDLE):
            raise OSError("Permission handle is unavailable.")
        cleanup.callback(self._close, handle)
        return handle

    def _token(self, cleanup: ExitStack) -> int:
        """Snapshot the primary token used by CreateProcess, never a substitute."""
        token = wintypes.HANDLE()
        if not self.process_token(self.current_process(), 0xA, ctypes.byref(token)):
            raise OSError("Launch token is unavailable.")
        return self._snapshot_token(token, cleanup)

    def _snapshot_token(self, token: wintypes.HANDLE, cleanup: ExitStack) -> int:
        self._own_handle(token.value, cleanup)
        impersonation = wintypes.HANDLE()
        # AccessCheck requires an impersonation token; no impersonation is set.
        if not self.duplicate(token, 2, ctypes.byref(impersonation)):
            raise OSError("Effective token could not be queried.")
        return self._own_handle(impersonation.value, cleanup)

    def _tokens(self, cleanup: ExitStack) -> tuple[int, ...]:
        primary = self._token(cleanup)
        thread = wintypes.HANDLE()
        if self.thread_token(self.current_thread(), 0xA, True, ctypes.byref(thread)):
            return primary, self._snapshot_token(thread, cleanup)
        if ctypes.get_last_error() != _ERROR_NO_TOKEN:
            raise OSError("Effective token is unavailable.")
        return (primary,)

    def _has_dangerous_privileges(self, token: int) -> bool:
        dangerous = set()
        for name in _DANGEROUS_PRIVILEGES:
            luid = _Luid()
            if not self.privilege_value(None, name, ctypes.byref(luid)):
                raise OSError("Privilege identity is unavailable.")
            identity = luid.low, luid.high
            if identity == (0, 0) or identity in dangerous:
                raise OSError("Privilege identity is invalid.")
            dangerous.add(identity)
        length = wintypes.DWORD()
        offset = _TokenPrivileges.entries.offset
        if (
            self.token_info(token, 3, None, 0, ctypes.byref(length))
            or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER
            or not offset <= length.value <= _MAX_PRIVILEGE_BYTES
        ):
            raise OSError("Token privilege size is unavailable.")
        capacity = length.value
        buffer = ctypes.create_string_buffer(capacity)
        if (
            not self.token_info(token, 3, buffer, capacity, ctypes.byref(length))
            or not offset <= length.value <= capacity
        ):
            raise OSError("Token privileges are unavailable.")
        count = wintypes.DWORD.from_buffer(buffer).value
        entry_size = ctypes.sizeof(_Privilege)
        if offset + count * entry_size != length.value:
            raise OSError("Token privileges are malformed.")
        seen = set()
        unsafe = False
        for index in range(count):
            entry = _Privilege.from_buffer(buffer, offset + index * entry_size)
            identity = entry.luid.low, entry.luid.high
            if identity in seen or entry.attributes & ~0x80000007:
                raise OSError("Token privileges are malformed.")
            seen.add(identity)
            unsafe |= identity in dangerous
        return unsafe

    def _map_dacl(self, descriptor, mapping: _GenericMapping) -> None:
        """Map ordinary ACEs in the private descriptor copy, never on disk.

        AccessCheck does not normalize generic ACE masks. Map both allow and
        deny masks first, retaining ACE order, SID and inheritance flags. Any
        unsupported (e.g. conditional/object) ACE fails closed.
        """
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        dacl = ctypes.c_void_p()
        if not self.get_dacl(
            descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
        ):
            raise OSError("Permission DACL is unavailable.")
        if not present.value or not dacl.value:
            return  # AccessCheck treats an absent/null DACL as unrestricted.
        info = _AclSizeInfo()
        if (
            not self.valid_acl(dacl)
            or not self.acl_info(dacl, ctypes.byref(info), ctypes.sizeof(info), 2)
            or info.count > 4096
        ):
            raise OSError("Permission DACL is invalid.")
        for index in range(info.count):
            ace = ctypes.c_void_p()
            if not self.get_ace(dacl, index, ctypes.byref(ace)) or not ace.value:
                raise OSError("Permission ACE is unavailable.")
            header = ctypes.cast(ace, ctypes.POINTER(_AceHeader)).contents
            if header.type not in (0, 1) or header.size < 8:
                raise OSError("Permission ACE is unsupported.")
            mask = ctypes.cast(ace.value + 4, ctypes.POINTER(wintypes.DWORD))
            self.map_mask(mask, ctypes.byref(mapping))
            if mask.contents.value & ~mapping.all:
                raise OSError("Permission ACE contains unknown rights.")

    def _granted_access(self, descriptor, token: int) -> int:
        mapping = _GenericMapping(0x120089, 0x120116, 0x1200A0, 0x1F01FF)
        self._map_dacl(descriptor, mapping)
        capacity = 1024
        for _attempt in range(2):
            privileges = ctypes.create_string_buffer(capacity)
            length = wintypes.DWORD(capacity)
            granted = wintypes.DWORD()
            allowed = wintypes.BOOL()
            if self.access_check(
                descriptor,
                token,
                _MAXIMUM_ALLOWED,
                ctypes.byref(mapping),
                privileges,
                ctypes.byref(length),
                ctypes.byref(granted),
                ctypes.byref(allowed),
            ):
                if not allowed.value and granted.value:
                    raise OSError("Permission result is inconsistent.")
                # Generic ACEs can leave generic bits in MAXIMUM_ALLOWED output.
                # Never interpret those as an absence of specific write rights.
                self.map_mask(ctypes.byref(granted), ctypes.byref(mapping))
                if granted.value & ~mapping.all:
                    raise OSError("Permission result contains unknown rights.")
                return granted.value
            if (
                ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER
                or not capacity < length.value <= _MAX_PRIVILEGE_BYTES
            ):
                break
            capacity = length.value
        raise OSError("Effective permissions could not be verified.")

    def can_modify(self, path: str) -> bool:
        with ExitStack() as cleanup:
            # READ_CONTROL and READ_ATTRIBUTES only. Never request write access.
            handle = self._own_handle(
                self.open_file(path, _READ_CONTROL | 0x80, 7, None, 3, 0x02200000, None),
                cleanup,
            )
            attributes = _AttributeTagInfo()
            if (
                self.file_type(handle) != 1
                or not self.file_info(
                    handle, 9, ctypes.byref(attributes), ctypes.sizeof(attributes)
                )
                or attributes.attributes & (0x400 | 0x40)
            ):
                raise OSError("Permission target is not a verified local object.")
            descriptor = ctypes.c_void_p()
            # SE_FILE_OBJECT; OWNER, GROUP and DACL, no SACL/privilege changes.
            result = self.security_info(
                handle, 1, 7, None, None, None, None, ctypes.byref(descriptor)
            )
            if descriptor.value:
                cleanup.callback(self._free, descriptor)
            if result or not descriptor.value:
                raise OSError("Permission descriptor is unavailable.")
            tokens = self._tokens(cleanup)
            for token in tokens:
                if self._has_dangerous_privileges(token):
                    return True
                if self._granted_access(descriptor, token) & _MODIFY_RIGHTS:
                    return True
            return False


def current_user_can_modify(path: str) -> bool | None:
    """Return mutation/capability risk for both tokens; unknown fails closed.

    The trust caller also checks the target type and each ancestor. Rechecking
    the volume/parent here prevents this permission entry from touching remote
    paths, and opening the final component without following reparses checks
    the object whose security descriptor is actually used.
    """
    try:
        if not _is_windows() or type(path) is not str:
            return None
        normalized = _lexical_directory(path)
        if (
            normalized is None
            or path != path.strip(" ")
            or '"' in path
            or _local_directory_state(ntpath.dirname(normalized)) is not True
        ):
            return None
        return _NativeAccess().can_modify(normalized)
    except Exception:
        return None
