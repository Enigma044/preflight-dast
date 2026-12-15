"""Reading and atomically replacing small files that another process (UI, CLI) uses at the same time.

On Windows a swap fails while someone reads the file, and a read fails during a swap. Both clear up within
milliseconds, so retry for a bounded time instead of crashing the run or mistaking "busy" for "empty".
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

_ATTEMPTS, _PAUSE_S = 100, 0.01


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
