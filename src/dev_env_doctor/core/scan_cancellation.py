"""Parent-local cancellation intent. No protocol fields or resource ownership."""

from threading import Event, Lock

from dev_env_doctor.core.scan_control import StopReason


class ScanCancelled(Exception):
    def __init__(self) -> None:
        super().__init__("Scan cancellation requested.")


class ScanCancellation:
    def __init__(self) -> None:
        self._event = Event()
        self._lock = Lock()
        self._reason: StopReason | None = None
        self._sealed = False

    def request(self, reason: StopReason = StopReason.USER_REQUEST) -> bool:
        if not isinstance(reason, StopReason) or reason not in (
            StopReason.USER_REQUEST,
            StopReason.WINDOW_CLOSE,
        ):
            raise ValueError("Invalid cancellation reason.")
        with self._lock:
            if self._sealed:
                return False
            if self._reason is None:
                self._reason = reason
                self._event.set()
            return True

    @property
    def reason(self) -> StopReason | None:
        with self._lock:
            return self._reason

    def check(self) -> None:
        if self._event.is_set():
            raise ScanCancelled()

    def seal(self) -> StopReason | None:
        """Linearize cancellation against terminal attestation; no OS I/O here."""
        with self._lock:
            self._sealed = True
            return self._reason
