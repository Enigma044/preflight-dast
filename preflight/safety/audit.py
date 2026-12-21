"""Hash-chained audit log (``audit.jsonl``). Secrets are redacted before anything is written.

Every line holds ``seq``, ``ts``, ``event``, ``data``, ``prev`` and ``hash`` where
``hash = sha256(prev + canonical_json(seq, ts, event, data))``. Editing, deleting or reordering
any line breaks the chain, which ``verify`` detects.

The chain alone cannot show that its end was cut off, so the newest ``seq`` and ``hash`` are also kept in
``<name>.head`` next to the log, and a running process can pass its own ``head`` to ``verify``. Someone who
can rewrite both files can still forge a whole log between runs; that needs a signing key or a remote copy.

More than one process may append (the gateway, and the control room or a CLI recording a human decision).
Each append holds an operating-system lock on ``<name>.lock`` and, if the file grew since this process last
wrote, continues from the entry now at its end, so the chain stays one chain.

Each entry reaches the file in one ``write`` call and is synced to disk before ``append`` returns, so a
request is in the log before it is sent, even across a power cut. A process killed during that call can
still leave a partial last line with no newline. ``set_aside_torn_tail`` moves only that line to
``<name>.torn`` at start-up; any other damage still fails ``verify``, and a cut entry the head file had
already recorded counts as tampering.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import time
from collections.abc import Callable, Container, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .files import locked, replace_file
from .redaction import REDACTED, Redacted, redact_headers, redact_json, redact_text, redact_url

__all__ = ["GENESIS", "REDACTED", "AuditLog", "ChainReader", "Head", "Verification", "redact_headers",
           "redact_json", "redact_text", "redact_url"]

GENESIS = "0" * 64
_APPEND_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)  # O_BINARY: Windows
Head = tuple[int, str]  # (seq, hash) of an entry


def _plain(value: Any) -> Any:
    """``value`` as plain JSON types, like ``json.loads(json.dumps(value, default=str))`` but without the
    round trip, so a ``Redacted`` string stays marked and is not scanned a second time."""
    if isinstance(value, Redacted):
        return value
    if isinstance(value, dict):
        return {_plain_key(k): _plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(v) for v in value]
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    return str.__str__(value) if isinstance(value, str) else str(value)


def _plain_key(key: Any) -> str:
    if isinstance(key, str):
        return str.__str__(key)
    if key is None or isinstance(key, bool | int | float):
        return json.dumps(key)  # what json.dumps makes of a key that is not a string
    raise TypeError(f"keys must be str, int, float, bool or None, not {type(key).__name__}")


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


class ChainReader:
    """Reads an audit log forward from where the last read stopped, checking every link on the way.

    Memory stays constant however long the log is, and a caller that reads again sees only the entries
    appended since (the safety panel calls this on every state change). A last line with no newline yet is
    left for the next read. After a broken link the reader stops for good and ``error`` says why.
    """

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.offset = 0  # bytes of complete lines already read
        self.entries = 0
        self.prev = GENESIS
        self.error = ""
        self.hash_at: dict[int, str] = {}  # hashes of the entries a caller asked to watch

    def follow(self, watch: Container[int] = ()) -> Iterator[dict[str, Any]]:
        if self.error or not self.path.exists():
            return
        with self.path.open("rb") as fh:
            fh.seek(self.offset)
            for raw in fh:
                if not raw.endswith(b"\n"):
                    return
                self.offset += len(raw)
                if not raw.strip():
                    continue
                n = self.entries + 1
                try:
                    rec = json.loads(raw)
                    if rec["seq"] != n:
                        self.error = f"seq gap at line {n}"
                    elif rec["prev"] != self.prev:
                        self.error = f"broken link at seq {n}"
                    elif rec["hash"] != _digest(self.prev, rec["seq"], rec["ts"], rec["event"], rec["data"]):
                        self.error = f"hash mismatch at seq {n}"
                except (ValueError, KeyError, TypeError) as exc:
                    self.error = f"unreadable entry {n}: {exc}"
                if self.error:
                    return
                self.entries, self.prev = n, rec["hash"]
                if n in watch:
                    self.hash_at[n] = self.prev
                yield rec

    def unread_tail(self) -> bytes:
        """Whatever follows the last complete line (a line still being written, or garbage)."""
        if not self.path.exists():
            return b""
        with self.path.open("rb") as fh:
            fh.seek(self.offset)
            return fh.read()


class AuditLog:
    def __init__(self, path: Path | str, wall_clock=time.time):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = wall_clock
        self._lock = threading.Lock()
        self._head_path = self._head_file(self.path)
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        with locked(self._lock_path):  # a writer elsewhere may be halfway through a line
            self._size = self._file_size()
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
        return list(self.iter_entries(self.path))

    @staticmethod
    def iter_entries(path: Path) -> Iterator[dict[str, Any]]:
        """Every entry, one line at a time (the log can be far larger than memory should hold)."""
        if not path.exists():
            return
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)

    def _file_size(self) -> int:
        try:
            return self.path.stat().st_size
        except FileNotFoundError:
            return 0

    def _resume(self) -> tuple[int, str]:
        """The newest entry on disk, read from the end of the file (the log can be very large)."""
        with contextlib.suppress(FileNotFoundError), self.path.open("rb") as fh:
            end = fh.seek(0, os.SEEK_END)
            tail, cut = b"", end
            while cut > 0:
                step = min(64 * 1024, cut)
                fh.seek(cut - step)
                tail = fh.read(step) + tail
                cut -= step
                if tail.strip() and b"\n" in tail.rstrip():
                    break
            lines = tail.strip().splitlines()
            if lines:
                rec = json.loads(lines[-1])
                return rec["seq"], rec["hash"]
        return 0, GENESIS

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        # normalise to plain JSON, then redact here too so no caller can forget to (text the redactor
        # already produced, such as a response body, is not scanned twice)
        data = redact_json(_plain(data))
        with self._lock, locked(self._lock_path):
            size = self._file_size()
            if size != self._size:  # another process appended since this one last wrote
                self._seq, self._prev = self._resume()
            seq, ts = self._seq + 1, round(self._clock(), 6)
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
            self._seq, self._prev, self._size = seq, digest, size + len(line)
            replace_file(self._head_path, json.dumps({"seq": seq, "hash": digest}))
            return rec

    @classmethod
    def set_aside_torn_tail(cls, path: Path | str) -> bytes:
        """If the last line was cut off mid-write (no newline, not valid JSON), move it to ``<name>.torn``
        and return it. Returns b"" and changes nothing otherwise."""
        p = Path(path)
        if not p.exists():
            return b""
        with p.open("rb") as fh:  # look only at the end: the log can be very large
            size = fh.seek(0, os.SEEK_END)
            tail, cut = b"", size
            while cut > 0:
                step = min(64 * 1024, cut)
                fh.seek(cut - step)
                tail = fh.read(step) + tail
                cut -= step
                if b"\n" in tail[:-1] or cut == 0:
                    break
        if not tail or tail.endswith(b"\n"):
            return b""
        cut += tail.rfind(b"\n") + 1
        tail = tail[tail.rfind(b"\n") + 1:]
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
    def verify(cls, path: Path | str, expected_head: Head | None = None, *, reader: ChainReader | None = None,
               on_entry: Callable[[dict[str, Any]], None] | None = None) -> Verification:
        """Check every link, and that the log still contains the recorded head (nothing was cut off).

        A caller that needs the entries too passes ``on_entry`` (called for each entry in order) and its own
        new ``reader``, which afterwards follows only what is appended later: one pass reads the log."""
        p = Path(path)
        anchors = [expected_head] if expected_head else []
        try:
            raw = json.loads(cls._head_file(p).read_text(encoding="utf-8"))
            anchors.append((int(raw["seq"]), str(raw["hash"])))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return Verification(False, 0, f"unreadable head file: {exc}")

        reader = reader or ChainReader(p)
        for entry in reader.follow(watch={seq for seq, _ in anchors}):
            if on_entry is not None:
                on_entry(entry)
        if reader.error:
            return Verification(False, reader.entries + 1, reader.error)
        if reader.unread_tail().strip():
            return Verification(False, reader.entries + 1,
                                f"unreadable entry {reader.entries + 1}: incomplete last line")
        for seq, digest in anchors:
            known = GENESIS if seq == 0 else reader.hash_at.get(seq)
            if seq > reader.entries or known != digest:
                return Verification(False, reader.entries, f"log was cut or replaced: entry {seq} is missing")
        return Verification(True, reader.entries)


if __name__ == "__main__":  # python -m preflight.safety.audit verify | timeline | replay ...
    from preflight.safety.audit_cli import main

    raise SystemExit(main())
