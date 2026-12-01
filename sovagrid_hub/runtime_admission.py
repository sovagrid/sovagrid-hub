# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jigokuraku01
"""Nonblocking, process-shared activity leases for safe host maintenance.

Each lease opens its own file description: closing a short HTTP lease cannot
unlock a terminal or a concurrent request. Only the host creates this file and
holds the exclusive lock until both runtimes have stopped. Standalone Hubs that
do not configure the contract keep their previous behavior.
"""

from __future__ import annotations

import fcntl
import os
import stat
import threading
from contextlib import AbstractContextManager
from types import TracebackType


class RuntimeAdmissionError(Exception):
    """The host is maintaining this runtime, or the contract is unavailable."""


class RuntimeLease(AbstractContextManager[None]):
    def __init__(self, fd: int | None = None) -> None:
        self._fd = fd
        self._lock = threading.Lock()

    def __enter__(self) -> None:
        return None

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                fd, self._fd = self._fd, None
                # close releases only this open file description's flock.
                os.close(fd)

    def __exit__(self, exc_type: type[BaseException] | None,
                 exc_value: BaseException | None, traceback: TracebackType | None) -> None:
        self.close()


class RuntimeAdmission:
    CONTRACT = "flock-v1"

    def __init__(self, path: str | None = None) -> None:
        self._path = path

    @classmethod
    def from_environment(cls) -> RuntimeAdmission:
        # An explicitly empty setting is damaged configuration, not opt-out.
        return cls(os.environ.get("SOVAGRID_RUNTIME_ADMISSION_LOCK"))

    def _validate(self, fd: int) -> None:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1):
            raise RuntimeAdmissionError("Runtime activity lock is unavailable")
        assert self._path is not None
        current = os.stat(self._path, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise RuntimeAdmissionError("Runtime activity lock is unavailable")

    def _open(self) -> int:
        assert self._path is not None
        fd = os.open(self._path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            self._validate(fd)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def ready(self) -> bool:
        """Validate the contract even while the host holds its exclusive lock."""
        if self._path is None:
            return False
        try:
            os.close(self._open())
            return True
        except (OSError, RuntimeAdmissionError):
            return False

    def acquire(self) -> RuntimeLease:
        if self._path is None:
            return RuntimeLease()
        fd: int | None = None
        try:
            fd = self._open()
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            # Recheck the opened inode and host-owned metadata after locking.
            self._validate(fd)
            return RuntimeLease(fd)
        except (OSError, RuntimeAdmissionError) as exc:
            if fd is not None:
                os.close(fd)
            raise RuntimeAdmissionError("Server maintenance in progress; retry shortly") from exc
