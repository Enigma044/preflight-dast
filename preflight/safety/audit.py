"""Hash-chained audit log (``audit.jsonl``). Secrets are redacted before anything is written.

Every line holds ``seq``, ``ts``, ``event``, ``data``, ``prev`` and ``hash`` where
``hash = sha256(prev + canonical_json(seq, ts, event, data))``. Editing, deleting or reordering
any line breaks the chain, which ``verify`` detects.

The chain alone cannot show that its end was cut off, so the newest ``seq`` and ``hash`` are also kept in
``<name>.head`` next to the log, and a running process can pass its own ``head`` to ``verify``. Someone who
can rewrite both files can still forge a whole log between runs; that needs a signing key or a remote copy.

Each entry reaches the file in one ``write`` call and is synced to disk before ``append`` returns, so a
request is in the log before it is sent, even across a power cut. A process killed during that call can
still leave a partial last line with no newline. ``set_aside_torn_tail`` moves only that line to
``<name>.torn`` at start-up; any other damage still fails ``verify``, and a cut entry the head file had
already recorded counts as tampering.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .files import replace_file
from .redaction import REDACTED, redact_headers, redact_json, redact_text, redact_url

__all__ = ["GENESIS", "REDACTED", "AuditLog", "Head", "Verification", "redact_headers", "redact_json",
           "redact_text", "redact_url"]

GENESIS = "0" * 64
_APPEND_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)  # O_BINARY: Windows
Head = tuple[int, str]  # (seq, hash) of an entry


def _digest(prev: str, seq: int, ts: float, event: str, data: dict[str, Any]) -> str:
    body = json.dumps(
        {"seq": seq, "ts": ts, "event": event, "data": data},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Verification:
    ok: bool
    entries: int
    error: str = ""


class AuditLog:
    def __init__(self, path: Path | str, wall_clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = wall_clock
        self._lock = threading.Lock()
        self._head_path = self._head_file(self.path)
        self._seq, self._prev = self._resume()

    @staticmethod
    def _head_file(path: Path) -> Path:
        return path.with_name(path.name + ".head")

    @property
    def head(self) -> Head:
        """The newest entry this process knows about."""
        with self._lock:
            return self._seq, self._prev

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text(encoding="utf-8").splitlines() if x.strip()]

    def _resume(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        rec = json.loads(last)
        return rec["seq"], rec["hash"]

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        with self._lock:
            seq, ts = self._seq + 1, round(self._clock(), 6)
            # normalise to plain JSON, then redact here too so no caller can forget to
            data = redact_json(json.loads(json.dumps(data, default=str)))
            digest = _digest(self._prev, seq, ts, event, data)
            rec = {"seq": seq, "ts": ts, "event": event, "data": data,
                   "prev": self._prev, "hash": digest}
            line = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
            fd = os.open(self.path, _APPEND_FLAGS, 0o600)
            try:
                if os.write(fd, line) != len(line):
                    raise OSError(f"short write to {self.path.name}")
                os.fsync(fd)
            finally:
                os.close(fd)
            self._seq, self._prev = seq, digest
            replace_file(self._head_path, json.dumps({"seq": seq, "hash": digest}))
            return rec

    @classmethod
    def set_aside_torn_tail(cls, path: Path | str) -> bytes:
        """If the last line was cut off mid-write (no newline, not valid JSON), move it to ``<name>.torn``
        and return it. Returns b"" and changes nothing otherwise."""
        p = Path(path)
        if not p.exists():
            return b""
        data = p.read_bytes()
        if not data or data.endswith(b"\n"):
            return b""
        cut = data.rfind(b"\n") + 1
        tail = data[cut:]
        try:
            json.loads(tail)
            return b""  # a whole entry missing only its newline: leave it for verify to judge
        except ValueError:
            pass
        with p.with_name(p.name + ".torn").open("ab") as fh:
            fh.write(tail)
            fh.flush()
            os.fsync(fh.fileno())
        with p.open("r+b") as fh:
            fh.truncate(cut)
        return tail

    @classmethod
    def verify(cls, path: Path | str, expected_head: Head | None = None) -> Verification:
        """Check every link, and that the log still contains the recorded head (nothing was cut off)."""
        p = Path(path)
        anchors = [expected_head] if expected_head else []
        try:
            raw = json.loads(cls._head_file(p).read_text(encoding="utf-8"))
            anchors.append((int(raw["seq"]), str(raw["hash"])))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return Verification(False, 0, f"unreadable head file: {exc}")

        prev, hashes = GENESIS, [GENESIS]  # hashes[n] is the hash of entry n
        lines = p.read_text(encoding="utf-8").splitlines() if p.exists() else []
        for line in filter(str.strip, lines):
            count = len(hashes)
            try:
                rec = json.loads(line)
                if rec["seq"] != count:
                    return Verification(False, count, f"seq gap at line {count}")
                if rec["prev"] != prev:
                    return Verification(False, count, f"broken link at seq {count}")
                if rec["hash"] != _digest(prev, rec["seq"], rec["ts"], rec["event"], rec["data"]):
                    return Verification(False, count, f"hash mismatch at seq {count}")
            except (ValueError, KeyError, TypeError) as exc:
                return Verification(False, count, f"unreadable entry {count}: {exc}")
            prev = rec["hash"]
            hashes.append(prev)
        entries = len(hashes) - 1
        for seq, digest in anchors:
            if seq > entries or hashes[seq] != digest:
                return Verification(False, entries, f"log was cut or replaced: entry {seq} is missing")
        return Verification(True, entries)
