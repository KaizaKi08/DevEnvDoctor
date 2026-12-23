import ctypes
import io
import os
from contextlib import ExitStack
from ctypes import wintypes
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from dev_env_doctor.collectors import commands, executable_lookup
from dev_env_doctor.collectors import windows_permissions as permissions


@pytest.fixture
def native(monkeypatch):
    state = SimpleNamespace(
        granted=0x1200A9,
        error=1008,
        thread_error=1008,
        attributes=0,
        closed=[],
        freed=[],
        grants_by_token={},
        privileges_by_token={},
    )

    def output(value):
        def set_output(*args):
            args[-1]._obj.value = value
            return True

        return set_output

    def info(_handle, _kind, data, _size):
        data._obj.attributes = state.attributes
        return True

    def descriptor(*args):
        args[-1]._obj.value = 400
        return 0

    def check(_sd, _token, desired, mapping, _privileges, _length, granted, allowed):
        assert desired == 0x02000000
        assert mapping._obj.all == 0x1F01FF
        granted._obj.value = state.grants_by_token.get(_token, state.granted)
        allowed._obj.value = bool(granted._obj.value)
        return True

    def no_thread_token(*_args):
        state.error = state.thread_error
        return False

    def duplicate(token, _level, target):
        target._obj.value = 3 if token.value == 2 else 5
        return True

    def privilege_value(system, name, target):
        assert system is None
        target._obj.low = 100 + permissions._DANGEROUS_PRIVILEGES.index(name)
        target._obj.high = 0
        return True

    def token_info(token, kind, buffer, capacity, length):
        assert kind == 3
        entries = state.privileges_by_token.get(token, [])
        offset = permissions._TokenPrivileges.entries.offset
        size = ctypes.sizeof(permissions._Privilege)
        length._obj.value = offset + len(entries) * size
        if buffer is None or capacity < length._obj.value:
            state.error = 122
            return False
        wintypes.DWORD.from_buffer(buffer).value = len(entries)
        for index, (low, high, flags) in enumerate(entries):
            entry = permissions._Privilege.from_buffer(buffer, offset + index * size)
            entry.luid.low, entry.luid.high, entry.attributes = low, high, flags
        return True

    def map_mask(mask, mapping):
        target = ctypes.cast(mask, ctypes.POINTER(wintypes.DWORD))
        value = target.contents.value
        for bit, field in [
            (0x80000000, "read"),
            (0x40000000, "write"),
            (0x20000000, "execute"),
            (0x10000000, "all"),
        ]:
            if value & bit:
                value = (value & ~bit) | getattr(mapping._obj, field)
        target.contents.value = value

    def null_dacl(_descriptor, present, dacl, _defaulted):
        present._obj.value = True
        dacl._obj.value = None
        return True

    kernel = SimpleNamespace(
        CreateFileW=Mock(return_value=1),
        CloseHandle=Mock(side_effect=lambda h: state.closed.append(h) or True),
        LocalFree=Mock(side_effect=lambda sd: state.freed.append(sd.value)),
        GetFileType=Mock(return_value=1),
        GetFileInformationByHandleEx=Mock(side_effect=info),
        GetCurrentThread=Mock(return_value=-2),
        GetCurrentProcess=Mock(return_value=-1),
    )
    security = SimpleNamespace(
        OpenThreadToken=Mock(side_effect=no_thread_token),
        OpenProcessToken=Mock(side_effect=output(2)),
        DuplicateToken=Mock(side_effect=duplicate),
        LookupPrivilegeValueW=Mock(side_effect=privilege_value),
        GetTokenInformation=Mock(side_effect=token_info),
        GetSecurityInfo=Mock(side_effect=descriptor),
        AccessCheck=Mock(side_effect=check),
        MapGenericMask=Mock(side_effect=map_mask),
        GetSecurityDescriptorDacl=Mock(side_effect=null_dacl),
        IsValidAcl=Mock(return_value=True),
        GetAclInformation=Mock(return_value=True),
        GetAce=Mock(return_value=False),
    )
    loader = Mock(
        side_effect=lambda name, **_kwargs: {"kernel32": kernel, "advapi32": security}[name]
    )
    monkeypatch.setattr(permissions.ctypes, "WinDLL", loader, raising=False)
    monkeypatch.setattr(permissions.ctypes, "get_last_error", lambda: state.error, raising=False)
    monkeypatch.setattr(permissions, "_is_windows", lambda: True)
    gate = Mock(return_value=True)
    monkeypatch.setattr(permissions, "_local_directory_state", gate)
    return SimpleNamespace(state=state, kernel=kernel, security=security, loader=loader, gate=gate)


def test_read_only_acl_can_pass_even_when_os_access_claims_writable(native, monkeypatch):
    legacy = Mock(return_value=True)
    monkeypatch.setattr(os, "access", legacy)
    assert permissions.current_user_can_modify(r"C:\Trusted\python.exe") is False
    legacy.assert_not_called()
    assert native.state.closed == [3, 2, 1]
    assert native.state.freed == [400]
    args = native.kernel.CreateFileW.call_args.args
    assert args[1] == 0x20080  # READ_CONTROL | FILE_READ_ATTRIBUTES, no writes.
    assert args[4:] == (3, 0x02200000, None)  # Existing, non-following, directories supported.
    assert all(
        call.kwargs == {"use_last_error": True, "winmode": 0x800}
        for call in native.loader.call_args_list
    )


@pytest.mark.parametrize("right", [2, 4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000])
@pytest.mark.parametrize("attributes", [0, 1, 0x10])
def test_any_single_mutation_right_rejects_readonly_file_or_directory(native, right, attributes):
    native.state.granted = right
    native.state.attributes = attributes
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is True


def test_no_granted_access_is_not_misread_as_write_access(native):
    native.state.granted = 0
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is False


@pytest.mark.parametrize(
    "mask,expected",
    [(0x40000000, True), (0x10000000, True), (0x80000000, False), (0x20000000, False)],
)
def test_generic_granted_rights_are_mapped_before_deciding(native, mask, expected):
    native.state.granted = mask
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is expected


def test_unknown_granted_rights_cannot_be_interpreted_as_safe(native):
    native.state.granted = 0x02000000
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None


def test_inconsistent_access_status_fails_closed(native):
    def inconsistent(*args):
        args[-2]._obj.value = 2
        args[-1]._obj.value = False
        return True

    native.security.AccessCheck.side_effect = inconsistent
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None


def test_primary_and_effective_impersonation_tokens_are_both_checked(native):
    def opened(_thread, rights, open_as_self, out):
        assert rights == 0xA and open_as_self is True
        out._obj.value = 4
        return True

    native.security.OpenThreadToken.side_effect = opened
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is False
    native.security.OpenProcessToken.assert_called_once()
    assert [call.args[1] for call in native.security.AccessCheck.call_args_list] == [3, 5]
    assert native.state.closed == [5, 4, 3, 2, 1]


@pytest.mark.parametrize("error", [5, 1314, 1346])
def test_unknown_effective_token_cannot_be_ignored_after_primary_check(native, error):
    native.state.thread_error = error
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    native.security.OpenProcessToken.assert_called_once()
    native.security.AccessCheck.assert_not_called()
    assert native.state.closed == [3, 2, 1]


def _use_impersonation(native):
    def opened(_thread, _rights, _self, out):
        out._obj.value = 4
        return True

    native.security.OpenThreadToken.side_effect = opened


@pytest.mark.parametrize(
    "primary,thread,expected",
    [(0x1200A9, 0x1200A9, False), (2, 0x1200A9, True), (0x1200A9, 2, True), (2, 2, True)],
)
def test_mixed_token_write_access_cannot_hide_behind_other_identity(
    native, primary, thread, expected
):
    _use_impersonation(native)
    native.state.grants_by_token = {3: primary, 5: thread}
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is expected
    native.security.OpenProcessToken.assert_called_once()
    assert native.state.closed == [5, 4, 3, 2, 1]


def test_missing_primary_token_is_not_replaced_by_readonly_thread_token(native):
    _use_impersonation(native)
    native.security.OpenProcessToken.side_effect = None
    native.security.OpenProcessToken.return_value = False
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    native.security.AccessCheck.assert_not_called()
    native.security.OpenThreadToken.assert_not_called()
    assert native.state.closed == [1]


def test_thread_token_duplication_failure_cleans_up_primary_and_thread(native):
    _use_impersonation(native)
    original = native.security.DuplicateToken.side_effect

    def duplicate(token, level, target):
        return original(token, level, target) if token.value == 2 else False

    native.security.DuplicateToken.side_effect = duplicate
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    assert native.state.closed == [4, 3, 2, 1]


@pytest.mark.parametrize("name", permissions._DANGEROUS_PRIVILEGES)
@pytest.mark.parametrize("attributes", [0, 1, 2, 3])
@pytest.mark.parametrize("token", [3, 5])
def test_dangerous_privilege_presence_blocks_even_when_disabled(native, name, attributes, token):
    _use_impersonation(native)
    low = 100 + permissions._DANGEROUS_PRIVILEGES.index(name)
    native.state.privileges_by_token[token] = [(low, 0, attributes)]
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is True
    assert native.state.closed == [5, 4, 3, 2, 1]


def test_normal_nondangerous_privileges_do_not_disable_all_version_probes(native):
    native.state.privileges_by_token[3] = [(1000, 0, 2), (1001, 0, 0)]
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is False


@pytest.mark.parametrize("length", [0, 3, 65537])
def test_token_privilege_size_is_bounded_before_allocation(native, length):
    def query(_token, _kind, buffer, capacity, out):
        assert buffer is None and capacity == 0
        native.state.error = 122
        out._obj.value = length
        return False

    native.security.GetTokenInformation.side_effect = query
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    assert native.security.GetTokenInformation.call_count == 1


@pytest.mark.parametrize("succeeded,error", [(True, 122), (False, 5)])
def test_unexpected_privilege_size_probe_status_fails_closed(native, succeeded, error):
    def query(_token, _kind, _buffer, _capacity, out):
        native.state.error = error
        out._obj.value = 4
        return succeeded

    native.security.GetTokenInformation.side_effect = query
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    assert native.security.GetTokenInformation.call_count == 1


@pytest.mark.parametrize("error", [5, 122])
@pytest.mark.parametrize("token", [3, 5])
def test_privilege_query_failure_for_either_identity_never_reports_safe(native, error, token):
    _use_impersonation(native)
    original = native.security.GetTokenInformation.side_effect

    def query(handle, kind, buffer, capacity, out):
        if handle == token and buffer is not None:
            native.state.error = error
            return False
        return original(handle, kind, buffer, capacity, out)

    native.security.GetTokenInformation.side_effect = query
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    assert native.state.closed == [5, 4, 3, 2, 1]


@pytest.mark.parametrize("length,count", [(3, 0), (5, 0), (4, 1), (4, 0xFFFFFFFF)])
def test_truncated_or_inconsistent_privilege_data_is_rejected(native, length, count):
    original = native.security.GetTokenInformation.side_effect

    def query(token, kind, buffer, capacity, out):
        result = original(token, kind, buffer, capacity, out)
        if buffer is not None:
            out._obj.value = length
            wintypes.DWORD.from_buffer(buffer).value = count
        return result

    native.security.GetTokenInformation.side_effect = query
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None


@pytest.mark.parametrize("entries", [[(1000, 0, 8)], [(1000, 0, 0), (1000, 0, 2)]])
def test_malformed_privilege_attributes_and_duplicate_luids_fail_closed(native, entries):
    native.state.privileges_by_token[3] = entries
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None


@pytest.mark.parametrize("low", [0, 100])
def test_unresolvable_or_inconsistent_privilege_identity_is_not_ignored(native, low):
    def lookup(_system, _name, out):
        out._obj.low, out._obj.high = low, 0
        return True

    native.security.LookupPrivilegeValueW.side_effect = lookup
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None


@pytest.mark.parametrize(
    "function,result",
    [
        ("CreateFileW", None),
        ("CreateFileW", -1),
        ("GetFileType", 2),
        ("GetFileInformationByHandleEx", False),
        ("GetSecurityInfo", 5),
        ("OpenProcessToken", False),
        ("DuplicateToken", False),
        ("LookupPrivilegeValueW", False),
        ("GetTokenInformation", False),
        ("AccessCheck", False),
        ("GetSecurityDescriptorDacl", False),
        ("CloseHandle", False),
        ("LocalFree", 400),
    ],
)
def test_native_failures_including_cleanup_never_report_a_safe_object(native, function, result):
    library = native.kernel if hasattr(native.kernel, function) else native.security
    function = getattr(library, function)
    function.side_effect = None
    function.return_value = result
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None


@pytest.mark.parametrize("attributes", [0x400, 0x40, 0x410])
def test_reparse_and_device_handles_are_rejected_before_reading_acl(native, attributes):
    native.state.attributes = attributes
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    native.security.GetSecurityInfo.assert_not_called()
    assert native.state.closed == [1]


def test_privilege_buffer_retry_is_bounded(native):
    original = native.security.AccessCheck.side_effect

    def too_small(*args):
        args[5]._obj.value = 2048
        native.state.error = 122
        native.security.AccessCheck.side_effect = original
        return False

    native.security.AccessCheck.side_effect = too_small
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is False
    assert native.security.AccessCheck.call_count == 2


@pytest.mark.parametrize("length", [0, 1024, 65537])
def test_invalid_privilege_buffer_length_fails_closed(native, length):
    def failed(*args):
        native.state.error = 122
        args[5]._obj.value = length
        return False

    native.security.AccessCheck.side_effect = failed
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    assert native.security.AccessCheck.call_count == 1


def test_repeated_privilege_resize_request_stops_after_two_attempts(native):
    def failed(*args):
        native.state.error = 122
        args[5]._obj.value *= 2
        return False

    native.security.AccessCheck.side_effect = failed
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    assert native.security.AccessCheck.call_count == 2
    assert native.state.closed == [3, 2, 1]


@pytest.mark.parametrize(
    "stage",
    [
        "GetSecurityInfo",
        "AccessCheck",
        "CloseHandle",
        "GetTokenInformation",
        "LookupPrivilegeValueW",
        "OpenProcessToken",
        "DuplicateToken",
    ],
)
def test_api_exceptions_are_private_and_cleanup_continues(native, stage):
    library = native.kernel if hasattr(native.kernel, stage) else native.security
    getattr(library, stage).side_effect = OSError("synthetic-private-detail")
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    assert native.kernel.CloseHandle.call_count >= 1
    if stage == "CloseHandle":
        assert native.kernel.CloseHandle.call_count == 3
        assert native.state.freed == [400]


@pytest.mark.parametrize("stage", ["IsValidAcl", "GetAclInformation", "GetAce"])
def test_invalid_or_unreadable_dacl_stops_before_accesscheck(native, stage):
    def dacl(_descriptor, present, pointer, _defaulted):
        present._obj.value = True
        pointer._obj.value = 500
        return True

    def info(_acl, pointer, _size, _kind):
        pointer._obj.count = 1
        return True

    native.security.GetSecurityDescriptorDacl.side_effect = dacl
    native.security.GetAclInformation.side_effect = info
    getattr(native.security, stage).side_effect = None
    getattr(native.security, stage).return_value = False
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    native.security.AccessCheck.assert_not_called()


def test_unknown_ace_type_fails_closed(native):
    # A real memory buffer with an unsupported ACE header; never dereference fake pointers.
    header = permissions._AceHeader(9, 0, 8)

    def dacl(_descriptor, present, pointer, _defaulted):
        present._obj.value = True
        pointer._obj.value = 500
        return True

    def info(_acl, pointer, _size, _kind):
        pointer._obj.count = 1
        return True

    def ace(_acl, _index, pointer):
        pointer._obj.value = ctypes.addressof(header)
        return True

    native.security.GetSecurityDescriptorDacl.side_effect = dacl
    native.security.GetAclInformation.side_effect = info
    native.security.GetAce.side_effect = ace
    assert permissions.current_user_can_modify(r"C:\Trusted\target") is None
    native.security.AccessCheck.assert_not_called()


@pytest.mark.parametrize(
    "path",
    [r"\\server\share\x", r"\\?\UNC\server\share\x", r"X:\target", "relative", r"C:\a\..\target"],
)
def test_unsafe_volume_or_syntax_never_opens_a_file(native, path):
    native.gate.return_value = None
    assert permissions.current_user_can_modify(path) is None
    native.loader.assert_not_called()
    native.kernel.CreateFileW.assert_not_called()


@pytest.mark.parametrize(
    "tool,stdout",
    [("python", b"Python 3.13.9\n"), ("git", b"git version 2.53.0\n"), ("node", b"v22.1.0\n")],
)
@pytest.mark.parametrize("rights", [0x1200A9, 2, 0x10000, 0x40000])
@pytest.mark.parametrize(
    "context", ["primary", "mixed_primary_write", "primary_restore", "thread_restore"]
)
def test_version_probe_uses_native_acl_evidence_and_preserves_launch_controls(
    native, monkeypatch, tool, stdout, rights, context
):
    executable = rf"C:\Trusted\{tool}.exe"
    native.state.granted = rights
    if context != "primary":
        _use_impersonation(native)
    if context == "mixed_primary_write":
        native.state.grants_by_token = {3: 2, 5: 0x1200A9}
    elif context in ("primary_restore", "thread_restore"):
        token = 3 if context == "primary_restore" else 5
        native.state.privileges_by_token[token] = [(100, 0, 0)]
    monkeypatch.setattr(executable_lookup, "_is_windows", lambda: True)
    monkeypatch.setattr(executable_lookup, "_local_directory_state", lambda _path: True)
    monkeypatch.setattr(executable_lookup, "_candidate_is_regular_file", lambda _path: True)
    monkeypatch.setattr(executable_lookup, "_trusted_roots", lambda: (r"C:\Trusted",))
    monkeypatch.setattr(commands, "is_trusted_executable", executable_lookup.is_trusted_executable)
    monkeypatch.setattr(commands, "find_local_executable", lambda _name: executable)
    environment = {"SystemRoot": r"C:\Windows", "PATH": r"C:\Windows\System32"}
    monkeypatch.setattr(commands, "build_tool_environment", lambda _path: environment)
    process = SimpleNamespace(
        stdout=io.BytesIO(stdout),
        stderr=io.BytesIO(),
        returncode=0,
        wait=Mock(return_value=0),
        poll=Mock(return_value=0),
        kill=Mock(),
    )
    popen = Mock(return_value=process)
    monkeypatch.setattr(commands.subprocess, "Popen", popen)
    # Isolate the permission decision from the separately tested launch snapshot.
    monkeypatch.setattr(
        commands, "prepare_launch", lambda path: SimpleNamespace(cwd=r"C:\Windows\System32")
    )
    monkeypatch.setattr(commands, "verify_launch", lambda snapshot: True)
    result = commands.probe_tool(tool)
    if rights & permissions._MODIFY_RIGHTS or context != "primary":
        assert result.status is commands.ProbeStatus.FOUND_UNVERIFIED
        popen.assert_not_called()
    else:
        assert result.status is commands.ProbeStatus.VERIFIED
        assert result.version is not None
        assert popen.call_args.args == ([executable, "--version"],)
        assert popen.call_args.kwargs["shell"] is False
        assert popen.call_args.kwargs["env"] is environment
        process.wait.assert_called_once_with(timeout=5)
        # Both prelaunch trust passes check the file and approved parent.
        assert native.kernel.CreateFileW.call_count == 4


@pytest.mark.parametrize("right", [2, 4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000])
def test_supplemental_volume_root_gate_does_not_relax_sec001(native, monkeypatch, right):
    from dev_env_doctor.collectors import execution_guard as guard

    native.state.granted = right
    native.state.attributes = 0x10
    monkeypatch.setattr(guard, "_local_directory_state", lambda path: True)
    # All mutation rights still reject actual SEC-001 trusted objects.
    assert permissions.current_user_can_modify(r"C:\Trusted") is True
    # For the EXTRA volume-root check only, new-child creation does not
    # replace existing protected children. All replacement rights reject.
    assert guard._ancestor_can_modify("C:\\") is (right not in (2, 4))


@pytest.mark.parametrize("context", ["primary", "thread"])
def test_extra_root_gate_preserves_mixed_token_privilege_rejection(native, monkeypatch, context):
    from dev_env_doctor.collectors import execution_guard as guard

    _use_impersonation(native)
    native.state.granted = 4
    native.state.privileges_by_token[3 if context == "primary" else 5] = [(100, 0, 0)]
    monkeypatch.setattr(guard, "_local_directory_state", lambda path: True)
    assert guard._ancestor_can_modify("C:\\") is True


@pytest.mark.parametrize("failure", ["query", "cleanup", "volume"])
def test_extra_root_gate_keeps_api_and_cleanup_failure_closed(native, monkeypatch, failure):
    from dev_env_doctor.collectors import execution_guard as guard

    monkeypatch.setattr(guard, "_local_directory_state", lambda path: failure != "volume")
    if failure == "query":
        native.security.AccessCheck.side_effect = OSError("synthetic")
    elif failure == "cleanup":
        native.kernel.CloseHandle.return_value = False
        native.kernel.CloseHandle.side_effect = None
    assert guard._ancestor_can_modify("C:\\") is None


@pytest.mark.skipif(os.name != "nt", reason="Windows in-memory security descriptor validation")
@pytest.mark.parametrize(
    "dacl,expected",
    [
        ("(A;;GRGX;;;WD)", False),
        ("(A;;GW;;;WD)", True),
        ("(D;;0x000d0156;;;WD)(A;;GA;;;WD)", False),
        ("(D;;GW;;;WD)(A;;GA;;;WD)", True),  # WRITE_DAC/OWNER remain dangerous.
        ("(A;ID;GW;;;WD)", True),  # Inherited allow still applies.
        ("(A;OIIO;GW;;;WD)", False),  # Inherit-only is not effective on this object.
        ("", False),  # Empty DACL differs from null/unrestricted DACL.
        ("NO_ACCESS_CONTROL", True),
    ],
)
def test_native_accesscheck_with_synthetic_allow_deny_and_null_dacl(dacl, expected):
    # Real Windows API, synthetic descriptor in memory: no ACL/file/account changes.
    api = permissions._NativeAccess()
    security = ctypes.WinDLL("advapi32", use_last_error=True, winmode=0x800)
    convert = security.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = (
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    )
    convert.restype = wintypes.BOOL
    descriptor = ctypes.c_void_p()
    assert convert("O:SYG:SYD:" + dacl, 1, ctypes.byref(descriptor), None)
    with ExitStack() as cleanup:
        cleanup.callback(api._free, descriptor)
        token = api._token(cleanup)
        assert bool(api._granted_access(descriptor, token) & permissions._MODIFY_RIGHTS) is expected


@pytest.mark.skipif(os.name != "nt", reason="Windows file-handle permission validation")
def test_native_owned_fixture_file_is_not_trusted_as_readonly(tmp_path):
    target = tmp_path / "synthetic-permission-fixture.dat"
    target.write_bytes(b"synthetic")
    assert permissions.current_user_can_modify(str(target)) is True
