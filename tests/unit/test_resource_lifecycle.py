"""Lifecycle regression with real adapters and synthetic Windows API results."""

from types import SimpleNamespace

import pytest

from dev_env_doctor.core import scan_coordinator, scan_ipc
from dev_env_doctor.core.scan_control import ScanDeadline, StopReason
from dev_env_doctor.core.scan_coordinator import ScanCoordinator
from dev_env_doctor.core.scan_ipc import FramedTransport, IpcError, PipePair
from dev_env_doctor.core.scan_protocol import encode_message
from dev_env_doctor.core.scan_supervisor import EvidenceStatus
from dev_env_doctor.core.scan_worker import WorkerSession, WorkerState
from dev_env_doctor.core.windows_api import WAIT_OBJECT_0, WAIT_TIMEOUT, ProcessHandles
from dev_env_doctor.core.windows_job import CleanupObservation, WindowsJob, WindowsResourceError

SESSION = "c" * 32


def frame(kind, sequence=0, payload=None):
    return encode_message(
        {
            "version": 1,
            "session_id": SESSION,
            "sequence": sequence,
            "type": kind,
            "payload": {} if payload is None else payload,
        }
    )


class Api:
    def __init__(self, failure=None, active=1):
        self.failure = failure
        self.initial_active = active
        self.active = 0
        self.exited = False
        self.code = 0
        self.events = []
        self.closed = []
        self.terminations = 0

    def create_job(self):
        return 11

    def configure_job(self, job):
        pass

    def create_suspended_process(self, *args, **kwargs):
        if self.failure == "creation":
            raise OSError("synthetic creation failure")
        self.active = self.initial_active
        return ProcessHandles(21, 22)

    def is_process_in_job(self, *args):
        return True

    def resume_thread(self, thread):
        return True

    def wait_process(self, process, timeout_ms):
        self.events.append("wait")
        if self.failure == "wait_error":
            raise OSError("synthetic wait failure")
        return WAIT_OBJECT_0 if self.exited else WAIT_TIMEOUT

    def get_exit_code(self, process):
        return self.code

    def terminate_job(self, job):
        self.events.append("terminate")
        self.terminations += 1
        if self.failure == "terminate_error":
            raise OSError("synthetic termination failure")
        if self.failure == "terminate_false":
            return False
        if self.failure != "wait_timeout":
            self.exited = True
            self.code = 1
        if self.failure != "descendants":
            self.active = 0
        return True

    def query_active_processes(self, job):
        self.events.append("query")
        if self.failure == "query":
            raise OSError("synthetic query failure")
        return self.active

    def close_handle(self, handle):
        self.events.append("handle_close")
        if self.failure == "handle_close" and handle == 21:
            return False
        assert handle not in self.closed
        self.closed.append(handle)
        return True


class Endpoint:
    def __init__(self, api):
        self.api = api
        self.incoming = bytearray(frame("READY"))
        self.closed = False
        self.close_count = 0
        self.interrupt = None
        self.write_failure = None
        self.close_result = True

    def read(self, size, timeout_ms):
        cancellation = getattr(self, "cancellation", None)
        if cancellation is not None:
            cancellation.check()
        if self.interrupt is not None:
            raise self.interrupt
        result = bytes(self.incoming[:size])
        del self.incoming[:size]
        return result

    def write(self, data, timeout_ms):
        if self.write_failure is not None:
            raise self.write_failure
        return len(data)

    def close(self):
        # A blocked OS close must not be attempted with owned processes alive.
        assert self.api.active == 0
        self.api.events.append("ipc_close")
        self.close_count += 1
        self.closed = True
        return self.close_result

    def bind_cancellation(self, cancellation):
        self.cancellation = cancellation


@pytest.fixture
def lab(monkeypatch):
    def make(failure=None, active=1, stage=None, child_close_failure=False):
        api = Api(failure, active)
        endpoint = Endpoint(api)
        child_closes = []

        def close_fd(fd):
            child_closes.append(fd)
            if child_close_failure and fd == 31:
                raise OSError("synthetic descriptor close failure")

        monkeypatch.setattr(scan_ipc, "os", SimpleNamespace(name="nt", close=close_fd))
        pair = PipePair(endpoint, (31, 32), (31, 32))
        job = WindowsJob(api)

        def factory(name, value):
            if stage == name:
                raise RuntimeError("synthetic factory failure")
            return value

        def environment():
            return factory("environment", {"PATH": r"C:\Windows\System32"})

        monkeypatch.setattr(scan_coordinator, "build_worker_environment", environment)
        coord = ScanCoordinator(
            SESSION,
            ScanDeadline(30),
            pipe_factory=lambda: pair,
            job_factory=lambda: factory("job", job),
            transport_factory=lambda parent: factory("transport", FramedTransport(parent)),
            worker_factory=lambda **kwargs: factory("worker", WorkerSession(**kwargs)),
        )
        return SimpleNamespace(
            api=api, endpoint=endpoint, pair=pair, job=job, coord=coord, child_closes=child_closes
        )

    return make


def start(lab):
    lab.coord.start(("fixed-worker",), remaining_timeout_ms=500)
    lab.coord.wait_ready()
    lab.coord.send_start()


def assert_reaped(lab):
    assert lab.job.snapshot.process_exit_confirmed
    assert lab.job.snapshot.job_active_processes == 0
    assert lab.job.snapshot.cleanup is CleanupObservation.CONFIRMED
    assert sorted(lab.api.closed) == [11, 21, 22]
    assert lab.child_closes == [31, 32]
    assert lab.endpoint.closed


def test_sent_stop_is_not_a_job_cleanup_exemption(lab):
    state = lab(active=3)
    start(state)
    state.coord.request_stop(StopReason.USER_REQUEST)
    sent = state.coord.send_stop(StopReason.USER_REQUEST)
    assert sent.facts.stop_sent and not sent.stop_required and sent.cleanup_required
    final = state.coord.close_resources()
    assert_reaped(state)
    assert state.api.terminations == 1
    assert state.api.events.index("terminate") < state.api.events.index("ipc_close")
    assert not final.facts.stop_observed and not final.result_available
    state.coord.close_resources()
    assert state.api.terminations == 1 and len(state.api.closed) == 3


def test_failed_stop_send_still_reaps_job(lab):
    state = lab()
    start(state)
    state.endpoint.write_failure = OSError("synthetic write failure")
    state.coord.request_stop(StopReason.USER_REQUEST)
    with pytest.raises(IpcError):
        state.coord.send_stop(StopReason.USER_REQUEST)
    assert_reaped(state)
    assert not state.coord.close_resources().result_available


@pytest.mark.parametrize("active", [0, 1, 3])
def test_direct_exit_and_job_membership_are_independent(lab, active):
    state = lab()
    start(state)
    state.endpoint.incoming.extend(
        frame(
            "RESULT_CANDIDATE",
            1,
            {
                "report": {
                    "schema_version": "1.0",
                    "metadata": {
                        "scan_time": "2026-01-01T00:00:00+00:00",
                        "app_version": "0.1.0",
                        "platform": "Windows",
                        "python_version": "3.13.9",
                    },
                    "diagnostics": [],
                }
            },
        )
    )
    state.coord.receive_worker_message()
    state.api.exited = True
    state.api.active = active
    state.coord.observe_process(0)
    state.coord.observe_job()
    final = state.coord.close_resources()
    assert_reaped(state)
    assert state.api.terminations == (0 if active == 0 else 1)
    assert final.result_available is (active == 0)


@pytest.mark.parametrize(
    "failure",
    ["terminate_false", "terminate_error", "wait_timeout", "wait_error", "query", "descendants"],
)
def test_uncertain_quiescence_keeps_handles_and_does_not_close_blocked_ipc(
    lab, failure, monkeypatch
):
    state = lab(failure)
    start(state)
    ticks = iter([0, 2])
    monkeypatch.setattr(
        scan_coordinator,
        "time",
        SimpleNamespace(monotonic=lambda: next(ticks), sleep=lambda _: None),
    )
    state.coord.request_stop(StopReason.USER_REQUEST)
    state.coord.send_stop(StopReason.USER_REQUEST)
    final = state.coord.close_resources()
    assert not state.endpoint.closed and not state.api.closed
    assert state.job.snapshot.job_handle == 11
    assert state.job.snapshot.cleanup is CleanupObservation.UNCONFIRMED
    assert final.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    assert final.lifecycle.state.value == "stop_unconfirmed" and not final.result_available


@pytest.mark.parametrize("stage", ["job", "transport", "worker", "environment"])
def test_every_factory_failure_releases_already_owned_pipe_ends(lab, stage):
    state = lab(stage=stage)
    with pytest.raises(RuntimeError):
        state.coord.start(("fixed-worker",), remaining_timeout_ms=500)
    assert state.endpoint.closed and state.child_closes == [31, 32]
    assert state.coord.decision.facts.resources.parent_resources_closed is EvidenceStatus.CONFIRMED
    assert state.coord.decision.lifecycle.state.value == "failed"
    state.coord.close_resources()
    assert state.child_closes == [31, 32]


def test_process_creation_failure_releases_pipes_without_inventing_exit(lab):
    state = lab("creation")
    with pytest.raises(WindowsResourceError):
        state.coord.start(("fixed-worker",), remaining_timeout_ms=500)
    final = state.coord.close_resources()
    assert state.endpoint.closed and state.child_closes == [31, 32]
    assert final.facts.resources.worker_absent
    assert final.facts.resources.worker_exited is EvidenceStatus.UNKNOWN
    assert not final.result_available


@pytest.mark.parametrize("failed_end", ["child", "parent"])
def test_partial_start_close_failure_is_sticky(lab, failed_end):
    state = lab(stage="job", child_close_failure=failed_end == "child")
    state.endpoint.close_result = failed_end != "parent"
    with pytest.raises(RuntimeError):
        state.coord.start(("fixed-worker",), remaining_timeout_ms=500)
    first = state.coord.decision
    final = state.coord.close_resources()
    assert first.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    assert final.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    assert state.child_closes == [31, 32] and not final.result_available


@pytest.mark.parametrize("operation", ["ready", "start", "stop", "candidate", "close"])
@pytest.mark.parametrize("error_type", [KeyboardInterrupt, SystemExit])
def test_base_exception_reaps_job_before_transport_close(lab, operation, error_type):
    state = lab()
    error = error_type()
    state.coord.start(("fixed-worker",), remaining_timeout_ms=500)
    if operation != "ready":
        state.coord.wait_ready()
    if operation in {"stop", "candidate", "close"}:
        state.coord.send_start()
    if operation in {"ready", "candidate"}:
        state.endpoint.interrupt = error
        action = (
            state.coord.wait_ready if operation == "ready" else state.coord.receive_worker_message
        )
    elif operation in {"start", "stop"}:
        state.endpoint.write_failure = error
        if operation == "stop":
            state.coord.request_stop(StopReason.USER_REQUEST)
        action = (
            state.coord.send_start
            if operation == "start"
            else lambda: state.coord.send_stop(StopReason.USER_REQUEST)
        )
    else:
        original = state.endpoint.close

        def close():
            original()
            raise error

        state.endpoint.close = close
        action = state.coord.close_resources
    if operation == "close":
        final = action()
        assert final.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    else:
        with pytest.raises(error_type) as raised:
            action()
        assert raised.value is error
    assert state.api.exited and state.api.active == 0
    assert len(state.api.closed) == 3
    assert state.api.events.index("terminate") < state.api.events.index("ipc_close")
    assert not state.coord.decision.result_available


def test_standalone_session_does_not_close_blocked_transport_when_job_stop_fails(lab):
    state = lab("terminate_false")
    state.job.start(("fixed-worker",), remaining_timeout_ms=500)
    session = WorkerSession(job=state.job, transport=FramedTransport(state.endpoint))
    session.close()
    assert session.state is WorkerState.FAILED
    assert not state.endpoint.closed and not state.api.closed


def test_handle_close_failure_never_becomes_cleanup_success(lab):
    state = lab("handle_close")
    start(state)
    final = state.coord.close_resources()
    assert final.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    assert state.job.snapshot.process_handle == 21
    assert not final.result_available


@pytest.mark.parametrize("active", [None, False, -1, "0"])
def test_invalid_job_observation_cannot_authorize_ipc_close(lab, active):
    state = lab()
    start(state)
    state.api.query_active_processes = lambda _: active
    final = state.coord.close_resources()
    assert not state.endpoint.closed and not state.api.closed
    assert final.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    assert not final.result_available


@pytest.mark.parametrize("code", [None, False, "0"])
def test_invalid_exit_code_cannot_authorize_ipc_close(lab, code):
    state = lab()
    start(state)
    state.api.exited, state.api.code, state.api.active = True, code, 0
    final = state.coord.close_resources()
    assert not state.endpoint.closed and not state.api.closed
    assert final.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    assert not final.result_available


def test_conflicting_exit_observations_preserve_failure_evidence(lab):
    state = lab()
    start(state)
    state.api.exited, state.api.active, state.api.code = True, 0, 7
    state.coord.observe_process(0)
    state.job._exit_code = 0  # Synthetic contradiction, not a real second exit.
    final = state.coord.close_resources()
    assert final.facts.resources.exit_code == 7
    assert final.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    assert not final.result_available


@pytest.mark.parametrize("failure", ["terminate_false", "wait_timeout", "query"])
def test_base_exception_identity_survives_cleanup_failure(lab, failure):
    state = lab(failure)
    start(state)
    error = KeyboardInterrupt()
    state.endpoint.interrupt = error
    with pytest.raises(KeyboardInterrupt) as raised:
        state.coord.receive_worker_message()
    assert raised.value is error
    assert not state.endpoint.closed and not state.api.closed
    assert (
        state.coord.decision.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    )
    assert not state.coord.decision.result_available


@pytest.mark.parametrize("operation", ["read", "write"])
@pytest.mark.parametrize("error_type", [KeyboardInterrupt, SystemExit])
def test_interrupted_blocked_io_thread_is_released_before_descriptor_close(
    monkeypatch, operation, error_type
):
    import queue
    import threading

    api = Api()
    job = WindowsJob(api)
    entered, released, finished = threading.Event(), threading.Event(), threading.Event()
    closed = []
    error = error_type()
    incoming = bytearray(frame("READY"))
    interrupt = False

    class InterruptQueue(queue.Queue):
        def get(self, *args, **kwargs):
            if interrupt:
                assert entered.wait(1)
                raise error
            return super().get(*args, **kwargs)

    def blocked_io(*args):
        entered.set()
        try:
            assert released.wait(1), "Synthetic blocked I/O was not released"
            return b"" if operation == "read" else len(args[-1])
        finally:
            finished.set()

    def read(fd, size):
        if interrupt:
            return blocked_io(fd, size)
        result = bytes(incoming[:size])
        del incoming[:size]
        return result

    original_terminate = api.terminate_job

    def terminate(handle):
        result = original_terminate(handle)
        released.set()  # Model the peer's pipe handles disappearing on Job exit.
        return result

    def close(fd):
        assert api.active == 0 and api.exited
        assert fd not in closed
        closed.append(fd)

    api.terminate_job = terminate
    monkeypatch.setattr(scan_ipc, "os", SimpleNamespace(read=read, write=blocked_io, close=close))
    monkeypatch.setattr(scan_ipc, "queue", SimpleNamespace(Queue=InterruptQueue, Empty=queue.Empty))
    endpoint = scan_ipc.PipeEndpoint(41, 42)
    worker = WorkerSession(job=job, transport=FramedTransport(endpoint), session_id=SESSION)
    worker.start(("fixed-worker",), remaining_timeout_ms=500)
    if operation == "write":
        worker.wait_ready()
    interrupt = True
    try:
        with pytest.raises(error_type) as raised:
            worker.wait_ready() if operation == "read" else worker.send_start(100)
        assert raised.value is error
        assert finished.is_set()
        assert endpoint.close() is True
        assert closed == [41, 42]
        assert job.snapshot.cleanup is CleanupObservation.CONFIRMED
        assert worker.state is WorkerState.FAILED
    finally:
        released.set()


@pytest.mark.parametrize(
    "stage",
    [
        "WAITING_READY",
        "SENDING_START",
        "RECEIVING_WORKER_MESSAGE",
        "VALIDATING_RESULT",
        "OBSERVING_PROCESS_EXIT",
        "CLOSING_IPC",
        "FINALIZING",
        None,
    ],
)
def test_cancellation_uses_real_coordinator_job_reaping_and_terminal_boundary(lab, stage):
    from dev_env_doctor.core.models import ScanReport
    from dev_env_doctor.core.scan_cancellation import ScanCancellation
    from dev_env_doctor.core.scan_coordinator import DiagnosticStage
    from dev_env_doctor.core.scan_worker_entry import _candidate_payload
    from dev_env_doctor.core.supervised_scan import SupervisedScanError, run_supervised_scan

    state = lab(active=2)
    state.endpoint.incoming.extend(
        frame("RESULT_CANDIDATE", 1, {"report": _candidate_payload(ScanReport())})
    )
    token = ScanCancellation()
    original_read = state.endpoint.read

    def read(size, timeout):
        result = original_read(size, timeout)
        if not state.endpoint.incoming:
            state.api.exited, state.api.active = True, 0
        return result

    state.endpoint.read = read

    def observe(event):
        if stage is not None and event.stage is DiagnosticStage[stage]:
            token.request()
            token.request()

    def call():
        return run_supervised_scan(
            20,
            cancellation=token,
            coordinator_factory=lambda *a: state.coord,
            diagnostic_observer=observe,
        )

    if stage is None:
        assert isinstance(call(), ScanReport)
        assert not token.request()  # Completion was sealed before success.
    else:
        with pytest.raises(SupervisedScanError) as error:
            call()
        assert error.value.code == "SCAN_CANCELLED"
        assert not state.coord.decision.result_available
    assert state.api.active == 0 and state.api.exited
    assert state.job.snapshot.cleanup is CleanupObservation.CONFIRMED
    assert sorted(state.api.closed) == [11, 21, 22]
    assert state.endpoint.close_count == 1
    assert state.coord.resources.parent_resources_closed is EvidenceStatus.CONFIRMED


@pytest.mark.parametrize("failure", ["query", "terminate_false", "wait_timeout", "descendants"])
def test_cancel_unknown_job_state_never_closes_ipc_or_claims_cancelled(lab, failure):
    from dev_env_doctor.core.scan_cancellation import ScanCancellation
    from dev_env_doctor.core.supervised_scan import SupervisedScanError, run_supervised_scan

    state = lab(failure)
    token = ScanCancellation()

    def observe(event):
        if event.stage.value == "WAITING_READY":
            token.request()

    with pytest.raises(SupervisedScanError) as error:
        run_supervised_scan(
            20,
            cancellation=token,
            coordinator_factory=lambda *a: state.coord,
            diagnostic_observer=observe,
        )
    assert error.value.code == "CLEANUP_UNCONFIRMED"
    assert error.value.cleanup_owner is state.coord
    assert not state.endpoint.closed and not state.api.closed
    assert not state.coord.decision.result_available
    assert state.coord.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED


@pytest.mark.parametrize("failure", [None, "query", "terminate_false", "descendants"])
def test_complete_candidate_with_live_descendant_reaps_before_ipc(lab, failure):
    from dev_env_doctor.core.models import ScanReport
    from dev_env_doctor.core.scan_worker_entry import _candidate_payload
    from dev_env_doctor.core.supervised_scan import SupervisedScanError, run_supervised_scan

    state = lab(failure)
    state.endpoint.incoming.extend(
        frame("RESULT_CANDIDATE", 1, {"report": _candidate_payload(ScanReport())})
    )
    read = state.endpoint.read

    def read_and_exit(size, timeout):
        data = read(size, timeout)
        if not state.endpoint.incoming:
            state.api.exited = True  # Direct Worker only; Job still owns a child.
        return data

    state.endpoint.read = read_and_exit
    attempts = []
    close = state.endpoint.close

    def close_checked():
        attempts.append(state.api.active)
        return close()

    state.endpoint.close = close_checked
    with pytest.raises(SupervisedScanError) as error:
        run_supervised_scan(20, coordinator_factory=lambda *args: state.coord)
    if failure is None:
        assert error.value.code == "SCAN_NOT_SUCCESSFUL"
        assert attempts == [0]
        assert state.api.events.index("terminate") < state.api.events.index("ipc_close")
        assert state.job.snapshot.cleanup is CleanupObservation.CONFIRMED
    else:
        assert error.value.code == "CLEANUP_UNCONFIRMED"
        assert attempts == []
        assert not state.api.closed
        assert error.value.cleanup_owner is state.coord
    assert not state.coord.decision.result_available


@pytest.mark.parametrize("timeout_first", [True, False])
@pytest.mark.parametrize("failure", [None, "query"])
def test_cancel_preserves_supervisor_first_cause(lab, timeout_first, failure):
    from dev_env_doctor.core.scan_cancellation import ScanCancellation
    from dev_env_doctor.core.scan_control import CleanupStatus, ScanLifecycleState
    from dev_env_doctor.core.supervised_scan import SupervisedScanError, run_supervised_scan

    state = lab(failure)
    now = [100.0]
    state.coord.supervisor._deadline = ScanDeadline(1, clock=lambda: now[0])
    token = ScanCancellation()

    def observe(event):
        if event.stage.value == "WAITING_READY":
            if timeout_first:
                now[0] = 102.0
            token.request()
            token.request()
        elif event.stage.value == "FINALIZING":
            now[0] = 103.0  # Cancellation has already been accepted by Supervisor.

    with pytest.raises(SupervisedScanError) as error:
        run_supervised_scan(
            20,
            cancellation=token,
            coordinator_factory=lambda *args: state.coord,
            diagnostic_observer=observe,
        )
    decision = state.coord.decision
    assert decision.lifecycle.stop_reason is (
        StopReason.DEADLINE_EXCEEDED if timeout_first else StopReason.USER_REQUEST
    )
    if failure:
        assert error.value.code == "CLEANUP_UNCONFIRMED"
        assert decision.lifecycle.cleanup_status is CleanupStatus.UNCONFIRMED
    else:
        assert error.value.code == ("SCAN_TIMED_OUT" if timeout_first else "SCAN_CANCELLED")
        assert decision.lifecycle.state is (
            ScanLifecycleState.TIMED_OUT if timeout_first else ScanLifecycleState.STOPPED
        )


@pytest.mark.parametrize(
    "failure", [None, "query", "terminate_false", "wait_timeout", "descendants"]
)
def test_direct_ipc_close_enforces_job_gate_and_is_repeatable(lab, failure):
    state = lab(failure)
    start(state)
    decision = state.coord.close_ipc()
    if failure:
        assert not state.endpoint.closed
        assert not state.api.closed
        assert decision.facts.resources.parent_resources_closed is EvidenceStatus.UNCONFIRMED
    else:
        assert state.endpoint.closed and state.api.active == 0 and state.api.exited
        assert state.api.events.index("terminate") < state.api.events.index("ipc_close")
        state.coord.close_ipc()
        assert state.endpoint.close_count == 1
        assert state.api.terminations == 1
        state.coord.close_resources()
        assert state.job.snapshot.cleanup is CleanupObservation.CONFIRMED


def test_success_then_cancel_preserves_formal_result(lab):
    from dev_env_doctor.core.models import ScanReport
    from dev_env_doctor.core.scan_cancellation import ScanCancellation
    from dev_env_doctor.core.scan_worker_entry import _candidate_payload
    from dev_env_doctor.core.supervised_scan import run_supervised_scan

    state = lab()
    state.endpoint.incoming.extend(
        frame("RESULT_CANDIDATE", 1, {"report": _candidate_payload(ScanReport())})
    )
    read = state.endpoint.read

    def read_and_exit(size, timeout):
        data = read(size, timeout)
        if not state.endpoint.incoming:
            state.api.exited, state.api.active = True, 0
        return data

    state.endpoint.read = read_and_exit
    token = ScanCancellation()
    assert isinstance(
        run_supervised_scan(20, cancellation=token, coordinator_factory=lambda *args: state.coord),
        ScanReport,
    )
    before = state.coord.decision
    assert not token.request()
    assert not token.request()
    after = state.coord.request_stop(StopReason.USER_REQUEST)
    assert after == before and after.result_available
