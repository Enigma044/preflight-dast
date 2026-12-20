"""The audit chain takes entries from more than one process (the gateway, and the control room or a CLI
recording a human decision) and stays one valid chain."""

import subprocess
import sys
import threading
from pathlib import Path

from preflight.safety.audit import AuditLog
from preflight.safety.files import locked

ROOT = Path(__file__).resolve().parent.parent


def test_two_writers_on_one_log_keep_one_valid_chain(tmp_path):
    gateway_side, ui_side = AuditLog(tmp_path / "audit.jsonl"), AuditLog(tmp_path / "audit.jsonl")
    for i in range(5):
        gateway_side.append("request", i=i)
        ui_side.append("human_decision", i=i)
    result = AuditLog.verify(tmp_path / "audit.jsonl")
    assert result.ok and result.entries == 10, result
    assert [e["seq"] for e in gateway_side.entries()] == list(range(1, 11))


def test_another_process_appending_at_the_same_time_keeps_the_chain_valid(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("gateway_start")
    child = subprocess.Popen(
        [sys.executable, "-c", "import sys\nfrom preflight.safety.audit import AuditLog\n"
         "log = AuditLog(sys.argv[1])\nfor i in range(60): log.append('human_decision', i=i)\n", str(path)],
        cwd=ROOT)
    for i in range(60):
        log.append("request", i=i)
    assert child.wait(timeout=60) == 0
    result = AuditLog.verify(path)
    assert result.ok and result.entries == 121, result


def test_an_append_waits_while_another_writer_holds_the_log(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    done = threading.Event()
    with locked(tmp_path / "audit.jsonl.lock"):  # another process is in the middle of its append
        writer = threading.Thread(target=lambda: (log.append("request"), done.set()))
        writer.start()
        assert not done.wait(0.3)
    writer.join(10)
    assert done.is_set() and AuditLog.verify(tmp_path / "audit.jsonl").ok
