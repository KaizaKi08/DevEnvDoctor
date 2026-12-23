"""Explicitly opted-in native resources, owned and reaped by each test."""

import ctypes
import json
import os
import time
from contextlib import ExitStack
from ctypes import wintypes

import pytest


@pytest.fixture
def native_scan_resources():
    if os.name != "nt" or not any(
        os.environ.get(name) == "1"
        for name in (
            "DEVENV_DOCTOR_RUN_WINDOWS_JOB_INTEGRATION",
            "DEVENV_DOCTOR_RUN_WINDOWS_INTEGRATION",
        )
    ):
        pytest.skip("Native Windows resource fixture requires explicit opt-in")

    from dev_env_doctor.collectors.windows_permissions import _NativeAccess
    from dev_env_doctor.core.scan_ipc import PipePair
    from dev_env_doctor.core.windows_api import NativeWindowsApi
    from dev_env_doctor.core.windows_job import CleanupObservation, WindowsJob

    permissions = _NativeAccess()
    with ExitStack() as cleanup:
        token = permissions._token(cleanup)
        elevated, size = wintypes.DWORD(), wintypes.DWORD()
        assert permissions.token_info(
            token, 20, ctypes.byref(elevated), ctypes.sizeof(elevated), ctypes.byref(size)
        ), "Cannot confirm non-elevated native test context"
        assert size.value == ctypes.sizeof(elevated) and elevated.value == 0, (
            "Native acceptance must not run elevated"
        )

    class TrackingApi(NativeWindowsApi):
        def __init__(self):
            super().__init__()
            self.created = 0
            self.closed = 0

        def create_suspended_process(self, *args, **kwargs):
            handles = super().create_suspended_process(*args, **kwargs)
            self.created += 1
            return handles

        def close_handle(self, handle):
            result = super().close_handle(handle)
            if result:
                self.closed += 1
            return result

    class Resources:
        def __init__(self):
            self.jobs = []
            self.pairs = []
            self.cleaned = False

        def new_job(self):
            api = TrackingApi()
            job = WindowsJob(api)
            self.jobs.append((job, api))
            return job

        def new_pair(self):
            pair = PipePair.create()
            self.pairs.append(pair)
            return pair

        def cleanup(self):
            if self.cleaned:
                return
            # Only these tests' own Jobs are terminated. Never kill by name/PID.
            errors = []
            fallback_terminations = 0
            for job, _api in reversed(self.jobs):
                try:
                    if job.snapshot.process_handle is not None:
                        job.wait(0)
                        if not job.snapshot.process_exit_confirmed:
                            fallback_terminations += 1
                            assert job.terminate(), "Owned Job termination was not confirmed"
                            job.wait(5000)
                        assert job.snapshot.process_exit_confirmed, "Owned process did not exit"
                    if job.snapshot.job_handle is not None:
                        if job.observe_job_empty().job_active_processes != 0:
                            fallback_terminations += 1
                            assert job.terminate(), "Owned descendant cleanup was not confirmed"
                        deadline = time.monotonic() + 5
                        while job.observe_job_empty().job_active_processes != 0:
                            assert time.monotonic() < deadline, "Owned Job did not become empty"
                            time.sleep(0.01)
                    job.close()
                    assert job.snapshot.cleanup is CleanupObservation.CONFIRMED
                except Exception as error:
                    errors.append(error)
            for pair in reversed(self.pairs):
                try:
                    assert pair.close_child_copies(), "Child pipe copies are not closed"
                    assert pair.parent.close(), "Parent IPC cleanup is not confirmed"
                except Exception as error:
                    errors.append(error)
            print(
                json.dumps(
                    {
                        "native_jobs": len(self.jobs),
                        "processes_created": sum(api.created for _, api in self.jobs),
                        "process_exits_confirmed": all(
                            job.snapshot.process_exit_confirmed
                            for job, api in self.jobs
                            if api.created
                        ),
                        "jobs_empty": all(
                            job.snapshot.job_active_processes == 0
                            for job, api in self.jobs
                            if api.created
                        ),
                        "owned_handle_closes": sum(api.closed for _, api in self.jobs),
                        "fallback_terminations": fallback_terminations,
                        "resource_cleanup_confirmed": not errors,
                    },
                    sort_keys=True,
                )
            )
            if errors:
                raise AssertionError("Native test resource cleanup was not confirmed") from errors[
                    0
                ]
            self.cleaned = True

    resources = Resources()
    try:
        yield resources
    finally:
        resources.cleanup()
