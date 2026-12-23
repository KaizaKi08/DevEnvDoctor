import os

import pytest

pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.environ.get("DEVENV_DOCTOR_RUN_WINDOWS_INTEGRATION") != "1",
    reason="Explicit Windows coordinator integration opt-in is not enabled",
)


@pytest.mark.parametrize("path_snapshot", [None, ""])
def test_windows_coordinator_integration_requires_explicit_stage_fixture(
    native_scan_resources, path_snapshot
):
    """Exercise legacy START and the current bounded input without private PATH data."""
    from dev_env_doctor.core.scan_control import ScanDeadline
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_ipc import FramedTransport
    from dev_env_doctor.core.scan_supervisor import EvidenceStatus

    coordinator = ScanCoordinator(
        "d" * 32,
        ScanDeadline(30.0),
        pipe_factory=native_scan_resources.new_pair,
        job_factory=native_scan_resources.new_job,
        transport_factory=lambda endpoint: FramedTransport(endpoint, timeout_ms=10000),
    )
    try:
        started = coordinator.start(
            remaining_timeout_ms=2000, require_path_snapshot=path_snapshot is not None
        )
        assert started.facts.worker_started is EvidenceStatus.CONFIRMED
        assert coordinator.child_copies_confirmed
        ready = coordinator.wait_ready()
        assert ready.facts.ready and ready.start_permitted
        running = coordinator.send_start(path_snapshot=path_snapshot)
        assert running.facts.start_authorized
        candidate = coordinator.receive_worker_message(remaining_timeout_ms=20000)
        assert candidate.facts.candidate_count == 1
        assert candidate.facts.report_validation is EvidenceStatus.CONFIRMED
        assert coordinator.candidate_diagnostics is not None
        candidate_report = coordinator.candidate_report
        assert candidate_report is not None
        assert set(candidate_report) == {"schema_version", "metadata", "diagnostics"}
        assert set(candidate_report["metadata"]) == {
            "scan_time",
            "app_version",
            "platform",
            "python_version",
        }

        exited = coordinator.observe_process(3000)
        assert exited.facts.resources.worker_exited is EvidenceStatus.CONFIRMED
        assert exited.facts.resources.exit_code == 0
        job = coordinator.observe_job()
        assert job.facts.resources.job_observed is EvidenceStatus.CONFIRMED
        assert job.facts.resources.job_active_processes == 0
        ipc = coordinator.close_ipc()
        assert ipc.facts.resources.ipc_closed is EvidenceStatus.CONFIRMED
        assert ipc.facts.resources.threads_finished is EvidenceStatus.CONFIRMED
        final = coordinator.close_resources()
        assert final.result_available is True
        assert coordinator.supervisor.result is not None
        assert coordinator.result_report == candidate_report
        assert final.facts.resources.parent_resources_closed is EvidenceStatus.CONFIRMED
        assert coordinator.state.value == "closed"
    finally:
        native_scan_resources.cleanup()


def test_windows_stop_before_start_is_fail_closed_without_claiming_ack(native_scan_resources):
    """The production one-shot entry does not implement cooperative STOP acknowledgements."""
    from dev_env_doctor.core.scan_control import ScanDeadline, ScanLifecycleState, StopReason
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_ipc import FramedTransport
    from dev_env_doctor.core.scan_worker_entry import WorkerExitCode

    coordinator = ScanCoordinator(
        "f" * 32,
        ScanDeadline(30),
        pipe_factory=native_scan_resources.new_pair,
        job_factory=native_scan_resources.new_job,
        transport_factory=lambda endpoint: FramedTransport(endpoint, timeout_ms=10000),
    )
    try:
        coordinator.start(remaining_timeout_ms=5000)
        assert coordinator.wait_ready().facts.ready
        coordinator.request_stop(StopReason.USER_REQUEST)
        sent = coordinator.send_stop(StopReason.USER_REQUEST)
        assert sent.facts.stop_sent and not sent.facts.stop_observed
        exited = coordinator.observe_process(5000)
        assert exited.facts.resources.exit_code == WorkerExitCode.STARTUP_FAILED
        assert not exited.result_available
        coordinator.observe_job()
        coordinator.close_ipc()
        final = coordinator.close_resources()
        assert final.lifecycle.state is not ScanLifecycleState.SUCCEEDED
        assert not final.result_available and not final.facts.stop_observed
        assert final.facts.resources.job_active_processes == 0
    finally:
        native_scan_resources.cleanup()


def test_windows_ready_timeout_reaps_process_before_returning(native_scan_resources):
    """A bounded, fixed non-protocol child must not survive failed READY."""
    import sys

    from dev_env_doctor.core.scan_control import ScanDeadline
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_ipc import FramedTransport, IpcError
    from dev_env_doctor.core.scan_supervisor import EvidenceStatus
    from dev_env_doctor.core.windows_job import CleanupObservation

    coordinator = ScanCoordinator(
        "a" * 32,
        ScanDeadline(10),
        pipe_factory=native_scan_resources.new_pair,
        job_factory=native_scan_resources.new_job,
        transport_factory=lambda endpoint: FramedTransport(endpoint, timeout_ms=50),
    )
    try:
        coordinator.start(
            (sys.executable, "-I", "-S", "-B", "-c", "import time; time.sleep(2)"),
            remaining_timeout_ms=2000,
        )
        with pytest.raises(IpcError):
            coordinator.wait_ready()
        # These must be production cleanup observations, before fixture fallback.
        job = native_scan_resources.jobs[0][0]
        assert job.snapshot.process_exit_confirmed
        assert job.snapshot.job_active_processes == 0
        assert job.snapshot.cleanup is CleanupObservation.CONFIRMED
        assert not coordinator.decision.result_available
        final = coordinator.close_resources()
        assert final.facts.resources.worker_exited is EvidenceStatus.CONFIRMED
        assert final.facts.resources.ipc_closed is EvidenceStatus.CONFIRMED
        assert final.facts.resources.threads_finished is EvidenceStatus.CONFIRMED
        assert final.facts.resources.parent_resources_closed is EvidenceStatus.CONFIRMED
        assert not final.result_available
    finally:
        native_scan_resources.cleanup()


@pytest.mark.parametrize("send_start", [False, True])
def test_windows_requested_stop_reaps_owned_worker_without_claiming_ack(
    native_scan_resources, send_start
):
    from dev_env_doctor.core.scan_control import ScanDeadline, StopReason
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_ipc import FramedTransport
    from dev_env_doctor.core.scan_supervisor import EvidenceStatus

    coordinator = ScanCoordinator(
        "b" * 32,
        ScanDeadline(30),
        pipe_factory=native_scan_resources.new_pair,
        job_factory=native_scan_resources.new_job,
        transport_factory=lambda endpoint: FramedTransport(endpoint, timeout_ms=10000),
    )
    try:
        coordinator.start(remaining_timeout_ms=2000)
        assert coordinator.wait_ready().facts.ready
        if send_start:
            assert coordinator.send_start().facts.start_authorized
        coordinator.request_stop(StopReason.WINDOW_CLOSE)
        final = coordinator.close_resources()
        assert not final.result_available and not final.facts.stop_observed
        assert final.facts.resources.worker_exited is EvidenceStatus.CONFIRMED
        assert final.facts.resources.job_active_processes == 0
        assert final.facts.resources.ipc_closed is EvidenceStatus.CONFIRMED
        assert final.facts.resources.threads_finished is EvidenceStatus.CONFIRMED
        assert final.facts.resources.parent_resources_closed is EvidenceStatus.CONFIRMED
    finally:
        native_scan_resources.cleanup()


def test_windows_sent_stop_reaps_unresponsive_worker(native_scan_resources):
    """The actual entry is stalled in a synthetic runner, never a real tool."""
    import sys
    from pathlib import Path

    from dev_env_doctor.core.scan_control import ScanDeadline, StopReason
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_ipc import FramedTransport
    from dev_env_doctor.core.scan_supervisor import EvidenceStatus
    from dev_env_doctor.core.windows_job import CleanupObservation

    pair = native_scan_resources.new_pair()
    session = "e" * 32
    bootstrap = (
        "import sys,time; "
        "sys.path.insert(0,sys.argv[1]); "
        "from dev_env_doctor.core import scan_worker_entry as entry; "
        "entry.runner.run_scan=lambda **kwargs: time.sleep(30); "
        "raise SystemExit(entry.main(sys.argv[2:]))"
    )
    coordinator = ScanCoordinator(
        session,
        ScanDeadline(30),
        pipe_factory=lambda: pair,
        job_factory=native_scan_resources.new_job,
        transport_factory=lambda endpoint: FramedTransport(endpoint, timeout_ms=5000),
    )
    try:
        coordinator.start(
            (
                sys.executable,
                "-B",
                "-c",
                bootstrap,
                str(Path(__file__).resolve().parents[2] / "src"),
                "--session",
                session,
                "--read-handle",
                str(pair.child_handles[0]),
                "--write-handle",
                str(pair.child_handles[1]),
                "--mode",
                "full_scan",
            ),
            remaining_timeout_ms=5000,
        )
        coordinator.wait_ready()
        coordinator.send_start()
        coordinator.request_stop(StopReason.USER_REQUEST)
        sent = coordinator.send_stop(StopReason.USER_REQUEST)
        assert sent.facts.stop_sent and not sent.stop_required and sent.cleanup_required
        final = coordinator.close_resources()
        job = native_scan_resources.jobs[0][0]
        assert job.snapshot.process_exit_confirmed and job.snapshot.exit_code != 0
        assert job.snapshot.job_active_processes == 0
        assert job.snapshot.cleanup is CleanupObservation.CONFIRMED
        assert final.facts.resources.parent_resources_closed is EvidenceStatus.CONFIRMED
        assert not final.result_available and not final.facts.stop_observed
        coordinator.close_resources()
    finally:
        native_scan_resources.cleanup()


def test_windows_job_factory_failure_closes_all_pipe_descriptors(native_scan_resources):
    from dev_env_doctor.core.scan_control import ScanDeadline
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_supervisor import EvidenceStatus

    pair = native_scan_resources.new_pair()
    descriptors = (pair.parent._read_fd, pair.parent._write_fd, *pair._child_fds)

    def failed_job():
        raise RuntimeError("Synthetic Job factory failure")

    coordinator = ScanCoordinator(
        "1" * 32, ScanDeadline(10), pipe_factory=lambda: pair, job_factory=failed_job
    )
    try:
        with pytest.raises(RuntimeError, match="Synthetic Job factory failure"):
            coordinator.start(remaining_timeout_ms=1000)
        for fd in descriptors:
            with pytest.raises(OSError):
                os.fstat(fd)
        final = coordinator.close_resources()
        assert final.facts.resources.worker_absent
        assert final.facts.resources.parent_resources_closed is EvidenceStatus.CONFIRMED
        assert not final.result_available
    finally:
        native_scan_resources.cleanup()


def test_windows_interrupted_blocked_read_reaps_job_before_ipc_close(native_scan_resources):
    import sys

    from dev_env_doctor.core.scan_control import ScanDeadline
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_ipc import FramedTransport
    from dev_env_doctor.core.scan_supervisor import EvidenceStatus
    from dev_env_doctor.core.windows_job import CleanupObservation

    error = KeyboardInterrupt()

    class InterruptedTransport(FramedTransport):
        def receive(self, timeout_ms=None):
            try:
                self._endpoint.read(4, 10)
            except TimeoutError:
                raise error from None
            raise AssertionError("The fixed child must not send any IPC")

    coordinator = ScanCoordinator(
        "2" * 32,
        ScanDeadline(10),
        pipe_factory=native_scan_resources.new_pair,
        job_factory=native_scan_resources.new_job,
        transport_factory=InterruptedTransport,
    )
    try:
        coordinator.start(
            (sys.executable, "-I", "-S", "-B", "-c", "import time; time.sleep(30)"),
            remaining_timeout_ms=1000,
        )
        with pytest.raises(KeyboardInterrupt) as raised:
            coordinator.wait_ready()
        assert raised.value is error
        job = native_scan_resources.jobs[0][0]
        assert job.snapshot.process_exit_confirmed and job.snapshot.job_active_processes == 0
        assert job.snapshot.cleanup is CleanupObservation.CONFIRMED
        operations = native_scan_resources.pairs[0].parent._operations
        assert operations and all(
            op.completed.is_set() and not op.thread.is_alive() for op in operations
        )
        final = coordinator.close_resources()
        assert final.facts.resources.parent_resources_closed is EvidenceStatus.CONFIRMED
        assert not final.result_available
    finally:
        native_scan_resources.cleanup()


@pytest.mark.parametrize("phase", ["ready", "candidate"])
def test_windows_cancel_pending_read_reaps_owned_job_and_io(native_scan_resources, phase):
    import sys
    import threading

    from dev_env_doctor.core.scan_cancellation import ScanCancellation
    from dev_env_doctor.core.scan_control import ScanDeadline
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_protocol import encode_message
    from dev_env_doctor.core.supervised_scan import SupervisedScanError, run_supervised_scan
    from dev_env_doctor.core.windows_job import CleanupObservation

    session = "3" * 32
    token = ScanCancellation()
    ready = encode_message(
        {"version": 1, "session_id": session, "sequence": 0, "type": "READY", "payload": {}}
    )
    pair = native_scan_resources.new_pair()
    # Fixed protocol fixture, no runner, tool probe or user configuration reads.
    script = "import os,msvcrt,time; "
    if phase == "candidate":
        script += (
            f"fd=msvcrt.open_osfhandle({pair.child_handles[1]},os.O_WRONLY|os.O_BINARY); "
            f"os.write(fd,{ready!r}); "
        )
    script += "time.sleep(30)"
    coordinator = ScanCoordinator(
        session,
        ScanDeadline(10),
        pipe_factory=lambda: pair,
        job_factory=native_scan_resources.new_job,
    )
    # Inject only the fixture's fixed entry at the existing command factory.
    # Keep the real START snapshot requirement and start() safeguards intact.
    coordinator._default_worker_command = lambda *args: (
        sys.executable,
        "-I",
        "-S",
        "-B",
        "-c",
        script,
    )
    timer = None

    def observe(event):
        nonlocal timer
        target = "WAITING_READY" if phase == "ready" else "RECEIVING_WORKER_MESSAGE"
        if event.stage.value == target and timer is None:
            timer = threading.Timer(0.15, token.request)
            timer.start()

    try:
        with pytest.raises(SupervisedScanError) as error:
            run_supervised_scan(
                10,
                cancellation=token,
                diagnostic_observer=observe,
                coordinator_factory=lambda *args: coordinator,
            )
        assert error.value.code == "SCAN_CANCELLED"
        job = native_scan_resources.jobs[0][0]
        assert job.snapshot.process_exit_confirmed
        assert job.snapshot.job_active_processes == 0
        assert job.snapshot.cleanup is CleanupObservation.CONFIRMED
        assert not coordinator.decision.result_available
        operations = pair.parent._operations
        assert operations and all(
            op.completed.is_set() and not op.thread.is_alive() for op in operations
        )
    finally:
        if timer is not None:
            timer.cancel()
            timer.join(1)
        native_scan_resources.cleanup()


def test_windows_worker_dll_reset_allows_later_native_imports(native_scan_resources):
    import sys

    from dev_env_doctor.core.windows_job import CleanupObservation

    # Separate source-mode process only. Never mutate the pytest/Qt host loader.
    script = (
        "from dev_env_doctor.collectors.execution_guard import "
        "initialize_worker_dll_search,_system_directory,_identity; "
        "assert initialize_worker_dll_search(); "
        "import _ssl,_hashlib,_socket,select,zlib; "
        "assert zlib.decompress(zlib.compress(b'fixed'))==b'fixed'; "
        "assert len(_identity(_system_directory(),directory=True)[1])==16"
    )
    job = native_scan_resources.new_job()
    try:
        job.start((sys.executable, "-I", "-B", "-c", script), remaining_timeout_ms=3000)
        job.authorize_resume()
        assert job.wait(10000).exit_code == 0
        assert job.observe_job_empty().job_active_processes == 0
        assert job.close().cleanup is CleanupObservation.CONFIRMED
    finally:
        native_scan_resources.cleanup()


def test_windows_complete_service_reaps_descendant_before_ipc_close(native_scan_resources):
    import sys

    from dev_env_doctor.core.models import ScanReport
    from dev_env_doctor.core.scan_control import ScanDeadline
    from dev_env_doctor.core.scan_coordinator import ScanCoordinator
    from dev_env_doctor.core.scan_ipc import FramedTransport
    from dev_env_doctor.core.scan_protocol import encode_message
    from dev_env_doctor.core.scan_worker_entry import _candidate_payload
    from dev_env_doctor.core.supervised_scan import SupervisedScanError, run_supervised_scan
    from dev_env_doctor.core.windows_job import CleanupObservation

    session = "5" * 32

    def frame(kind, sequence, payload):
        return encode_message(
            {
                "version": 1,
                "session_id": session,
                "sequence": sequence,
                "type": kind,
                "payload": payload,
            }
        )

    ready = frame("READY", 0, {})
    candidate = frame("RESULT_CANDIDATE", 1, {"report": _candidate_payload(ScanReport())})
    pair = native_scan_resources.new_pair()
    job = native_scan_resources.new_job()
    # Fixed protocol-only fixture; no collector, configuration or tool commands.
    script = (
        "import os,sys,msvcrt,subprocess\n"
        f"r=msvcrt.open_osfhandle({pair.child_handles[0]},os.O_RDONLY|os.O_BINARY)\n"
        f"w=msvcrt.open_osfhandle({pair.child_handles[1]},os.O_WRONLY|os.O_BINARY)\n"
        f"os.write(w,{ready!r})\n"
        "def read_exact(n):\n"
        " data=b''\n"
        " while len(data)<n:\n"
        "  chunk=os.read(r,n-len(data))\n"
        "  if not chunk: raise SystemExit(7)\n"
        "  data+=chunk\n"
        " return data\n"
        "read_exact(int.from_bytes(read_exact(4),'big'))\n"
        "env={k:os.environ[k] for k in ('SystemRoot','WINDIR','TEMP','TMP','PATH')"
        " if k in os.environ}\n"
        "subprocess.Popen([sys.executable,'-I','-S','-B','-c',"
        "'import time; time.sleep(30)'],env=env,close_fds=True)\n"
        f"os.write(w,{candidate!r})\n"
    )
    close_observations = []

    class CheckedTransport(FramedTransport):
        def close(self):
            close_observations.append(job.snapshot.job_active_processes)
            assert job.snapshot.process_exit_confirmed
            assert job.snapshot.job_active_processes == 0
            return super().close()

    coordinator = ScanCoordinator(
        session,
        ScanDeadline(20),
        pipe_factory=lambda: pair,
        job_factory=lambda: job,
        transport_factory=CheckedTransport,
    )
    coordinator._default_worker_command = lambda *args: (
        sys.executable,
        "-I",
        "-S",
        "-B",
        "-c",
        script,
    )
    active_before_close = []

    def observe(event):
        if event.stage.value == "OBSERVING_JOB":
            active_before_close.append(job.observe_job_empty().job_active_processes)

    try:
        with pytest.raises(SupervisedScanError) as error:
            run_supervised_scan(
                20, coordinator_factory=lambda *args: coordinator, diagnostic_observer=observe
            )
        assert (
            error.value.code == "SCAN_NOT_SUCCESSFUL"
        )  # Reaping a descendant never publishes success.
        assert active_before_close and active_before_close[0] >= 1
        assert close_observations and all(count == 0 for count in close_observations)
        assert job.snapshot.process_exit_confirmed and job.snapshot.exit_code == 0
        assert job.snapshot.job_active_processes == 0
        assert job.snapshot.cleanup is CleanupObservation.CONFIRMED
        assert not coordinator.decision.result_available
        assert all(
            op.completed.is_set() and not op.thread.is_alive() for op in pair.parent._operations
        )
    finally:
        native_scan_resources.cleanup()
