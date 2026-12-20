"""Reading, atomically replacing and locking small files that another process (UI, CLI) uses at the same time.

On Windows a swap fails while someone reads the file, and a read fails during a swap. Both clear up within
milliseconds, so retry for a bounded time instead of crashing the run or mistaking "busy" for "empty".

``locked`` serialises read-modify-write cycles across processes with an operating-system lock. The OS
releases it when the holder exits or crashes, so there is never a stale lock to guess about.
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
from collections.abc import Iterator
from pathlib import Path

_ATTEMPTS, _PAUSE_S = 100, 0.01
LOCK_WAIT_S = 30.0  # only a live holder stuck this long fails a caller; normal holds last milliseconds

if os.name == "nt":
    import msvcrt

    def _try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def _unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def locked(lock_path: Path, wait_s: float | None = None) -> Iterator[None]:
    """Hold an exclusive lock on ``lock_path``, waiting with backoff while another holder has it."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline, pause = time.monotonic() + (LOCK_WAIT_S if wait_s is None else wait_s), 0.005
        while not _try_lock(fd):
            if time.monotonic() > deadline:
                raise TimeoutError(f"{lock_path.name} is held by another process")
            time.sleep(pause)
            pause = min(pause * 2, 0.25)
        try:
            yield
        finally:
            _unlock(fd)
    finally:
        os.close(fd)


def replace_file(path: Path, text: str) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    for attempt in range(_ATTEMPTS):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == _ATTEMPTS - 1:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(_PAUSE_S)


def read_file(path: Path) -> str:
    """Raises FileNotFoundError if missing, PermissionError if still busy after the last attempt."""
    for _ in range(_ATTEMPTS - 1):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            time.sleep(_PAUSE_S)
    return path.read_text(encoding="utf-8")
