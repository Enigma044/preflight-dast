"""``python -m preflight.safety.audit``: read the audit chain as a reviewer would.

    verify                      check every link of out/audit.jsonl (and its head file)
    timeline                    one line per request, response, refusal and decision, in order
    replay --dry-run            a curl command per request, secrets as <REDACTED>; decisions, holds,
                                approvals, plan approvals (request, grant, each use, close) as comments
    replay --send SEQ --by NAME re-send the request at SEQ through the gateway [--approval ID]

Options: ``--out DIR`` (default ``out``), and for ``--send`` ``--policy DIR`` holding scope.yaml,
limits.yaml and reserved_actions.yaml (default: the shipped ones).

``--send`` is a person's action and goes through ``Gateway.send`` like any other request: scope, the kill
switch, rate limits and approvals all still apply, and the replay is itself audited. It never opens a
connection of its own. A request whose body was redacted or cut in the log is refused, since it cannot
be rebuilt faithfully. A redacted header is left out unless ``PREFLIGHT_REPLAY_<HEADER>`` supplies it
(``Authorization`` -> ``PREFLIGHT_REPLAY_AUTHORIZATION``); the supplied value is masked in the log.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .approval import require_human
from .audit import AuditLog
from .redaction import REDACTED, learn

_MARKERS = re.compile(r"\[REDACTED\]|\[MASKED present: yes(?:, masked at source)?\]")
_CUT = re.compile(r"\.\.\.\[(?:\+\d+ chars|truncated)\]$")


def _entries(out: Path) -> Iterator[dict[str, Any]]:
    return AuditLog.iter_entries(out / "audit.jsonl")


def _when(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(ts)) + f".{int(ts * 1000) % 1000:03d}"


def _summary(event: str, d: dict[str, Any]) -> tuple[str, str]:
    """(label, text) for one entry of the timeline."""
    if event == "request":
        return event, (f"{d.get('id', '')} {d.get('actor', '')} {d.get('method', '')} {d.get('url', '')}"
                       + (f"  ({d['purpose']})" if d.get("purpose") else ""))
    if event == "response":
        what = d.get("status", d.get("error", ""))
        return event, f"{d.get('id', '')} {what} {d.get('elapsed_ms', '')} ms {d.get('bytes', '')} bytes"
    if event == "refused":
        where = f"{d.get('id', '')} {d.get('method', '')} {d.get('url', '')}"
        return event, f"{where}: {d.get('reason')} {d.get('detail')}"
    if event == "held":
        return event, f"{d.get('approval_id')} rule={d.get('rule')} {d.get('method', '')} {d.get('url', '')}"
    if event == "approval_used":
        return event, (f"{d.get('approval_id')} approved by {d.get('approved_by')} "
                       f"{d.get('method')} {d.get('url')}")
    if event == "plan_approval_requested":
        return "plan_request", (f"{d.get('approval_id')} plan={d.get('plan')} version={d.get('version')} "
                                f"rules={','.join(d.get('rules') or [])} budget={d.get('budget')} "
                                f"ttl={d.get('ttl_s')}s personas={','.join(d.get('personas') or [])} "
                                f"endpoints={';'.join(_endpoints(d))}")
    if event == "plan_approval_used":
        return "plan_used", (f"{d.get('approval_id')} {d.get('id', '')} {d.get('actor', '')} "
                             f"{d.get('method')} {d.get('url')} as {d.get('template')} [{d.get('rule')}] "
                             f"{d.get('used')}/{d.get('budget')} approved by {d.get('approved_by')}")
    if event == "plan_approval_closed":
        return "plan_closed", (f"{d.get('approval_id')} plan={d.get('plan')} used {d.get('used')}/"
                               f"{d.get('budget')} ({d.get('reason', '')})")
    if event == "human_decision":
        target = d.get("approval_id") or ",".join(d.get("invariants") or []) or ""
        if d.get("action") in ("approve_plan", "deny_plan"):
            target += (f" plan={d.get('plan')} version={d.get('version')} budget={d.get('budget')} "
                       f"binding={str(d.get('binding_sha256', ''))[:12]}")
        reason = f" ({d['reason']})" if d.get("reason") else ""
        return "DECISION", f"{d.get('action')} {target} by {d.get('by')}{reason}".replace("  ", " ")
    keys = ("action", "reason", "detail", "version", "rule")
    return event, " ".join(f"{k}={d[k]}" for k in keys if d.get(k))[:160]


def _endpoints(d: dict[str, Any]) -> list[str]:
    return [f"{e.get('method')} {e.get('template')}" if isinstance(e, dict) else str(e)
            for e in d.get("endpoints") or []]


def timeline(out: Path) -> int:
    for e in _entries(out):
        label, text = _summary(e["event"], e["data"])
        print(f"#{e['seq']:<6} {_when(e['ts'])} {label:<14} {text}")
    return 0


def _placeholders(text: str) -> str:
    return _MARKERS.sub(lambda m: "<REDACTED>" if m.group(0) == REDACTED else "<MASKED>", text)


def curl(d: dict[str, Any]) -> str:
    parts = ["curl", "-X", str(d.get("method", "GET")), _placeholders(str(d.get("url", "")))]
    for name, value in (d.get("headers") or {}).items():
        parts += ["-H", f"{name}: {_placeholders(str(value))}"]
    if d.get("body"):
        parts += ["--data-raw", _placeholders(str(d["body"]))]
    return " ".join(shlex.quote(p) for p in parts)


def dry_run(out: Path) -> int:
    for e in _entries(out):
        d = e["data"]
        if e["event"] == "request":
            cut = "  [body cut in the log]" if _CUT.search(str(d.get("body", ""))) else ""
            purpose = f"  purpose={d['purpose']}" if d.get("purpose") else ""
            plan = f"  plan={d['plan']}" if d.get("plan") else ""
            print(f"# seq {e['seq']} {d.get('id', '')} actor={d.get('actor', '')} "
                  f"channel={d.get('channel', '')}{plan}{purpose}{cut}")
            print(curl(d))
        elif e["event"] in ("human_decision", "held", "approval_used", "refused", "approval_denied",
                            "plan_approval_requested", "plan_approval_used", "plan_approval_closed"):
            label, text = _summary(e["event"], d)
            print(f"# {label} seq {e['seq']}: {text}")
    return 0


def verify(out: Path) -> int:
    result = AuditLog.verify(out / "audit.jsonl")
    if result.ok and (out / "audit.jsonl").exists():
        print(f"OK: audit chain intact, {result.entries} entries ({out / 'audit.jsonl'})")
        return 0
    print(f"FAILED: {result.error or 'no audit log at ' + str(out / 'audit.jsonl')}")
    return 1


def send(out: Path, seq: int, by: str, approval_id: str | None, policy: Path | None) -> int:
    from .errors import ApprovalRequired, GatewayError, PolicyError
    from .gateway import SAFETY_DIR, Gateway
    from .killswitch import KillSwitchEngaged

    try:
        by = require_human(by)
    except PermissionError as exc:
        print(f"not sent: {exc}. Use --by <your name>")
        return 2
    entry = next((e for e in _entries(out) if e["seq"] == seq), None)
    if entry is None or entry["event"] != "request" or entry["data"].get("channel", "target") != "target":
        print(f"not sent: entry {seq} is not a request to the target")
        return 2
    d = entry["data"]
    body = str(d.get("body") or "")
    if _MARKERS.search(body) or _CUT.search(body):
        print(f"not sent: the body of entry {seq} was redacted or cut in the log, so it cannot be rebuilt")
        return 2
    headers, left_out = {}, []
    for name, value in (d.get("headers") or {}).items():
        if _MARKERS.search(str(value)):
            supplied = os.environ.get("PREFLIGHT_REPLAY_" + re.sub(r"[^A-Za-z0-9]", "_", name).upper())
            if supplied:
                learn(supplied, supplied.split(" ", 1)[-1])
                headers[name] = supplied
            else:
                left_out.append(name)
        else:
            headers[name] = str(value)
    if left_out:
        print(f"note: sending without {', '.join(left_out)} "
              "(redacted in the log; set PREFLIGHT_REPLAY_<NAME> to supply it)")
    pol = policy or SAFETY_DIR
    try:
        gw = Gateway(out_dir=out, scope_path=pol / "scope.yaml", limits_path=pol / "limits.yaml",
                     reserved_path=pol / "reserved_actions.yaml")
    except PolicyError as exc:
        print(f"not sent: the gateway refused to start: {exc}")
        return 2
    try:
        resp = gw.send(str(d.get("method", "GET")), str(d.get("url", "")), headers=headers,
                       content=body.encode() if body else None, actor=f"replay by {by}",
                       purpose=f"replay of audit seq {seq} ({d.get('id', '')})", approval_id=approval_id)
    except ApprovalRequired as held:
        print(f"held for approval {held.approval_id} ({held.rule}). A person approves it with "
              f"`python -m preflight.safety.approval approve {held.approval_id} --by NAME --out {out}`, "
              f"then rerun with --approval {held.approval_id}")
        return 3
    except (GatewayError, KillSwitchEngaged) as exc:
        print(f"not sent: {type(exc).__name__}: {exc}")
        return 2
    finally:
        gw.close()
    print(f"sent through the gateway as {resp.request_id}: HTTP {resp.status} ({len(resp.body)} bytes)")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    def opt(name: str) -> str | None:
        return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else None

    out = Path(opt("--out") or "out")
    cmd = args[0] if args else ""
    if cmd == "verify":
        return verify(out)
    if cmd == "timeline":
        return timeline(out)
    if cmd == "replay" and "--dry-run" in args:
        return dry_run(out)
    if cmd == "replay" and (seq := opt("--send")) and seq.isdigit():
        policy = opt("--policy")
        return send(out, int(seq), opt("--by") or "", opt("--approval"), Path(policy) if policy else None)
    print(__doc__)
    return 2
