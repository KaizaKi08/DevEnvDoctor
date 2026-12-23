import queue
import threading
from types import SimpleNamespace

import pytest

from dev_env_doctor.core import scan_ipc, supervised_scan
from dev_env_doctor.core.scan_cancellation import ScanCancellation, ScanCancelled
from dev_env_doctor.core.scan_control import StopReason


def test_request_idempotence_reason_and_completion_boundary():
    token = ScanCancellation()
    assert token.request()
    assert token.request(StopReason.WINDOW_CLOSE)
    assert token.reason is StopReason.USER_REQUEST
    with pytest.raises(ScanCancelled):
        token.check()
    assert token.seal() is StopReason.USER_REQUEST
    assert not token.request()
    complete = ScanCancellation()
    assert complete.seal() is None
    assert not complete.request()
    complete.check()


def test_precancelled_scan_creates_no_resources(monkeypatch):
    token = ScanCancellation()
    token.request()

    def factory(*args):
        pytest.fail("Cancelled scan must not create resources")

    with pytest.raises(supervised_scan.SupervisedScanError) as error:
        supervised_scan.run_supervised_scan(10, cancellation=token, coordinator_factory=factory)
    assert error.value.code == "SCAN_CANCELLED"


@pytest.mark.parametrize("operation", ["read", "write"])
def test_pending_io_cancellation_does_not_restart_or_close_io(monkeypatch, operation):
    token = ScanCancellation()
    entered, release = threading.Event(), threading.Event()
    calls = []

    def blocked(*args):
        calls.append(args)
        entered.set()
        assert release.wait(3)
        return b"x" if operation == "read" else 1

    close = []
    monkeypatch.setattr(
        scan_ipc, "os", SimpleNamespace(read=blocked, write=blocked, close=close.append)
    )
    endpoint = scan_ipc.PipeEndpoint(41, 42)
    endpoint.bind_cancellation(token)

    def cancel():
        assert entered.wait(1)
        token.request()

    thread = threading.Thread(target=cancel)
    thread.start()
    try:
        with pytest.raises(ScanCancelled):
            endpoint.read(1, 3000) if operation == "read" else endpoint.write(b"x", 3000)
        assert len(calls) == 1
        assert close == []  # Job owner must reap the peer before closing descriptors.
    finally:
        release.set()
        thread.join(1)
        assert endpoint.close()
        assert close == [41, 42]
        assert all(not record.thread.is_alive() for record in endpoint._operations)


def test_partial_frame_uses_one_absolute_deadline(monkeypatch):
    clock = [100.0]
    timeouts = []
    incoming = bytearray(b"\0\0\0\x03abc")

    class Endpoint:
        def read(self, count, timeout_ms):
            timeouts.append(timeout_ms)
            clock[0] += 0.1
            return bytes([incoming.pop(0)])

    monkeypatch.setattr(scan_ipc, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    assert scan_ipc.FramedTransport(Endpoint()).receive(timeout_ms=1000) == b"\0\0\0\x03abc"
    assert timeouts[0] == 1000
    assert all(a >= b for a, b in zip(timeouts, timeouts[1:], strict=False))
    assert timeouts[-1] <= 401


def test_drip_frame_cannot_extend_deadline(monkeypatch):
    clock = [100.0]
    calls = []

    class Endpoint:
        def read(self, count, timeout_ms):
            calls.append(timeout_ms)
            clock[0] += 0.3
            return b"\0"

    monkeypatch.setattr(scan_ipc, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    with pytest.raises(scan_ipc.IpcError):
        scan_ipc.FramedTransport(Endpoint()).receive(timeout_ms=500)
    assert len(calls) == 2


def test_cancellation_queue_wait_does_not_reset_deadline(monkeypatch):
    clock = [10.0]
    calls = []

    class EmptyQueue(queue.Queue):
        def get(self, timeout):
            calls.append(timeout)
            clock[0] += timeout
            raise queue.Empty

    # No actual blocked thread: isolate the wait policy and its absolute budget.
    class Thread:
        def __init__(self, **kwargs):
            pass

        def start(self):
            pass

    monkeypatch.setattr(scan_ipc, "queue", SimpleNamespace(Queue=EmptyQueue, Empty=queue.Empty))
    monkeypatch.setattr(
        scan_ipc,
        "threading",
        SimpleNamespace(Thread=Thread, Event=threading.Event, Lock=threading.Lock),
    )
    monkeypatch.setattr(scan_ipc, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    endpoint = scan_ipc.PipeEndpoint(41, 42)
    endpoint.bind_cancellation(ScanCancellation())
    with pytest.raises(TimeoutError):
        endpoint._call(lambda: None, 120)
    assert sum(calls) == pytest.approx(0.12)
    assert max(calls) <= 0.05
