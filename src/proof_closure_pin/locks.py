"""Stdlib-only inter-process file lock for POSIX and Windows."""

from __future__ import annotations

import errno
import os
import sys
import time
from pathlib import Path
from typing import Literal

if sys.platform == "win32":  # pragma: no cover - Windows backend
    import msvcrt
else:  # pragma: no cover - POSIX backend
    import fcntl


class LockTimeoutError(TimeoutError):
    """Raised when a bounded lock acquisition cannot complete in time."""


class InterProcessFileLock:
    """Exclusive crash-safe lock over byte zero of a dedicated file."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
        self._fd = os.open(self.path, flags, 0o600)
        os.set_inheritable(self._fd, False)
        self._held = False
        if os.fstat(self._fd).st_size < 1:
            os.lseek(self._fd, 0, os.SEEK_SET)
            os.write(self._fd, b"\0")
            os.fsync(self._fd)

    def fileno(self) -> int:
        return self._fd

    @property
    def held(self) -> bool:
        return self._held

    def try_acquire(self) -> bool:
        if self._held:
            return True
        try:
            if sys.platform == "win32":  # pragma: no cover
                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if self._is_contention(exc):
                return False
            raise
        self._held = True
        return True

    def acquire(
        self,
        timeout_seconds: float | None = None,
        *,
        poll_interval: float = 0.1,
    ) -> "InterProcessFileLock":
        if timeout_seconds is not None and timeout_seconds < 0:
            raise ValueError("lock timeout must be non-negative or None")
        deadline = None if timeout_seconds is None else time.monotonic() + timeout_seconds
        first_attempt = True
        while True:
            now = time.monotonic()
            if not first_attempt and deadline is not None and now >= deadline:
                raise LockTimeoutError(f"timed out waiting for lock {self.path}")
            if self.try_acquire():
                return self
            first_attempt = False
            if deadline is None:
                time.sleep(poll_interval)
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LockTimeoutError(f"timed out waiting for lock {self.path}")
            time.sleep(min(poll_interval, remaining))

    def release(self) -> None:
        if not self._held:
            return
        if sys.platform == "win32":  # pragma: no cover
            os.lseek(self._fd, 0, os.SEEK_SET)
            msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
        self._held = False

    def close(self) -> None:
        if self._fd < 0:
            return
        try:
            self.release()
        finally:
            os.close(self._fd)
            self._fd = -1

    def __enter__(self) -> "InterProcessFileLock":
        return self.acquire()

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> Literal[False]:
        del exc_type, exc, traceback
        self.close()
        return False

    @staticmethod
    def _is_contention(exc: OSError) -> bool:
        if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
            return True
        return getattr(exc, "winerror", None) == 33


__all__ = ["InterProcessFileLock", "LockTimeoutError"]
