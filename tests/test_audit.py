import json

from preflight.safety.audit import AuditLog, redact_headers, redact_json, redact_text, redact_url


def test_chain_verifies_and_resumes(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append("a", x=1)
    log.append("b", y=2)
    AuditLog(p).append("c")  # a new instance continues the chain
    v = AuditLog.verify(p)
    assert v.ok and v.entries == 3


def test_tamper_edit_delete_reorder_detected(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    for i in range(4):
        log.append("e", i=i)
    lines = p.read_text().splitlines()

    p.write_text("\n".join([lines[0], lines[1].replace('"i":1', '"i":9'), *lines[2:]]) + "\n")
    assert not AuditLog.verify(p).ok
    p.write_text("\n".join([lines[0], *lines[2:]]) + "\n")  # deletion
    assert not AuditLog.verify(p).ok
    p.write_text("\n".join([lines[1], lines[0], *lines[2:]]) + "\n")  # reorder
    assert not AuditLog.verify(p).ok


def test_redaction():
    hdr = redact_headers({"Authorization": "Bearer abcdef123456", "Accept": "x"})
    assert hdr["Authorization"] == "[REDACTED]" and hdr["Accept"] == "x"
    out = redact_json(
        {
            "password": "p",
            "nested": {"api_key": "k", "passport_no": "N123"},
            "note": "Bearer abcdef123456",
        }
    )
    assert out["password"] == "[REDACTED]" and out["nested"]["api_key"] == "[REDACTED]"
    assert out["nested"]["passport_no"] == "[MASKED present: yes]"  # personal data: named, never copied
    assert "abcdef123456" not in out["note"]
    assert "hunter2" not in redact_text("user=a&password=hunter2")
    assert "s3cr3t" not in redact_url("http://127.0.0.1:8000/x?token=s3cr3t&q=1")
    assert json.loads(redact_text('{"token":"t","q":1}'))["token"] == "[REDACTED]"


def _filled(tmp_path, n=6):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(n):
        log.append("e", i=i)
    return log, log.path, log.path.read_text().splitlines(keepends=True)


def test_cut_replaced_or_deleted_log_is_detected(tmp_path):
    log, p, lines = _filled(tmp_path)
    p.write_text("".join(lines[:3]))  # the rest is still a valid chain
    v = AuditLog.verify(p)
    assert not v.ok and "cut or replaced" in v.error
    p.unlink()
    assert not AuditLog.verify(p).ok

    other = tmp_path / "other"
    other.mkdir()
    _filled(other, 9)
    p.write_text((other / "audit.jsonl").read_text())  # a different, self-consistent log
    assert not AuditLog.verify(p).ok


def test_running_process_notices_even_if_the_head_file_is_forged_too(tmp_path):
    log, p, lines = _filled(tmp_path)
    p.write_text("".join(lines[:3]))
    entry = json.loads(lines[2])
    (tmp_path / "audit.jsonl.head").write_text(json.dumps({"seq": 3, "hash": entry["hash"]}))
    assert AuditLog.verify(p).ok  # both files agree, so the files alone cannot show it
    assert not AuditLog.verify(p, expected_head=log.head).ok


def test_crash_between_log_and_head_write_is_not_called_tampering(tmp_path):
    log, p, lines = _filled(tmp_path)
    (tmp_path / "audit.jsonl.head").write_text(json.dumps({"seq": 5, "hash": json.loads(lines[4])["hash"]}))
    assert AuditLog.verify(p).ok


def test_unreadable_head_file_fails_verification(tmp_path):
    log, p, _ = _filled(tmp_path)
    (tmp_path / "audit.jsonl.head").write_text("{}")
    assert not AuditLog.verify(p).ok


def test_opening_the_log_while_another_writer_appends_never_reads_half_a_line(tmp_path):
    """A human's decision opens its own AuditLog (the UI, the CLI, another thread) while the gateway is
    appending. Opening read the newest entry without the lock, so now and then it met a line half written
    and raised: the decision was lost, and a waiting check sat out its approval timeout."""
    import threading
    import time

    path = tmp_path / "audit.jsonl"
    gateway, stop, errors, opened = AuditLog(path), threading.Event(), [], 0

    def append():
        i = 0
        while not stop.is_set():
            gateway.append("response", body="x" * (2000 + (i * 997) % 9000), n=i)
            i += 1

    writer = threading.Thread(target=append)
    writer.start()
    try:
        end = time.monotonic() + 2.0
        while time.monotonic() < end:
            try:
                assert AuditLog(path).head[0] >= 0
                opened += 1
            except ValueError as exc:  # json.JSONDecodeError
                errors.append(exc)
    finally:
        stop.set()
        writer.join()
    assert opened and not errors, f"{len(errors)} of {opened + len(errors)} opens read half a line"
