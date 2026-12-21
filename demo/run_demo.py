"""``make demo``: the whole loop against our own synthetic target, offline.

deploy v1.0.0 (vulnerable) -> detect -> map -> propose (recorded replay) -> human confirms ->
checks -> verify twice with a control -> tickets -> deploy the fix v1.1.0 -> retest -> auto-close ->
v1.2.0 adds an endpoint with a bug -> caught on that deploy -> v1.3.0 brings S08 back -> reopened, and
adds a refund race (S33) -> caught by sending the same refund twice at once, under one plan approval.
On the way, one deliberate out-of-scope request is refused, and the operator stops the run with the
kill switch and releases it; the run resumes. The agent keeps watching until the demo stops it.

Lives outside preflight/ on purpose: it starts processes and plays the human/CI roles. The scripted
operator is named ``demo-operator`` and everything it does is shown on screen. Use ``--manual`` to
decide yourself in the UI instead.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench.metrics import clean_build_findings, collect  # noqa: E402
from bench.score import score, write_report  # noqa: E402
from preflight.discovery.rulebook import Rulebook  # noqa: E402
from preflight.orchestrator.factory import build  # noqa: E402
from preflight.reporting.tickets import TicketStore  # noqa: E402
from preflight.safety.approval import ApprovalQueue, PlanApprovals  # noqa: E402
from preflight.safety.errors import GatewayError  # noqa: E402
from preflight.ui import decisions  # noqa: E402  (records each invariant decision on the audit chain)
from target import gen_data  # noqa: E402
from target.bugs import BRIEF_BUG_IDS, BUG_IDS, INVENTORY_BUG_IDS, LOGIC_BUG_IDS  # noqa: E402
from target.store import DEPLOY_TOKEN  # noqa: E402

TARGET = "http://127.0.0.1:8000"
OPERATOR = "demo-operator"
DEPLOYS: list[dict] = []  # {version, ts, clean}: when each deploy took effect, for metrics.json


def say(who: str, msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {who:<10} {msg}", flush=True)


def deploy(version: str, mode: str, reset: bool, patched: tuple[str, ...] = (),
           features: tuple[str, ...] = ()) -> None:
    ts = time.time()  # before the request: detection times are then an upper bound, never negative
    r = httpx.post(f"{TARGET}/_deploy", headers={"x-deploy-token": DEPLOY_TOKEN}, timeout=10,
                   json={"version": version, "mode": mode, "reset": reset, "patched": list(patched),
                         "features": list(features)})
    r.raise_for_status()
    # "clean": every planted bug is fixed, so any finding in that build's regression sweep is a false
    # positive. Only this driver knows that; the agent never does.
    DEPLOYS.append({"version": version, "ts": ts, "clean": mode == "fixed"})


def wait_up(url: str, seconds: float = 20) -> None:
    end = time.time() + seconds
    while time.time() < end:
        try:
            if httpx.get(url, timeout=1).status_code < 500:
                return
        except httpx.HTTPError:
            time.sleep(0.2)
    raise SystemExit(f"{url} did not come up")


def operator(out: Path, stop: threading.Event, counts: dict, pace: float = 0.0) -> None:
    """Stand-in for the human: confirms what each deploy proposes (earlier decisions carry over, so
    after the first deploy only new or changed ones), approves each check plan's reserved requests once
    (a plan approval), any reserved request outside a plan approval one by one, and reviews each high or
    critical finding waiting in Needs Review (confirms it, so it is ticketed and exported)."""
    book, queue = Rulebook(out / "rulebook.json"), ApprovalQueue(out / "approvals.json")
    plans, store, seen = PlanApprovals(out / "plan_approvals.json"), TicketStore(out), None
    while not stop.is_set():
        mtime = store.path.stat().st_mtime if store.path.exists() else None
        if mtime != seen:  # read the tickets only when they changed
            seen = mtime
            for t in store.all():
                if t["status"] != "Needs Review":
                    continue
                try:
                    time.sleep(pace)
                    decisions.review_finding(store, t["id"], "confirm", OPERATOR,
                                             "demo: the scripted reviewer accepts two reproductions with a "
                                             "passing control")
                    counts["reviewed"] += 1
                except (KeyError, PermissionError, ValueError):
                    pass
        if book.awaiting_confirmation():
            time.sleep(max(2.0, pace * 5))  # let the UI show the proposals first
            ids = decisions.confirm_invariants(book, OPERATOR)
            for low in book.low_confidence_queue():
                decisions.confirm_low_confidence(book, low, OPERATOR)
                ids.append(low + " (low confidence)")
            say("operator", f"confirmed invariants: {', '.join(ids)}")
        for rec in plans.pending():
            try:
                time.sleep(pace * 2)  # slow mode: lets a viewer read the plan approval card
                plans.approve(rec["id"], OPERATOR)
                counts["plans"] += 1
                b = rec["binding"]
                say("operator", f"approved plan {b['plan']} on {b['version']}: up to {b['budget']} reserved "
                                f"requests ({', '.join(b['rules'])}) as {', '.join(b['personas'])}")
            except (KeyError, PermissionError):
                pass
        for rec in queue.pending():
            try:
                time.sleep(pace)  # slow mode: lets a viewer see each approval waiting
                queue.approve(rec["id"], OPERATOR)
                counts["approved"] += 1
            except (KeyError, PermissionError):
                pass
        time.sleep(0.15)


def wait_cycles(orch, n: int) -> None:
    """Until the agent has processed ``n`` deploys and is watching for the next one."""
    while not (orch.cycles >= n and orch.state == "MONITORING"):
        time.sleep(0.2)


FEATURE = ("booking_documents", "agency_notices")
RACE_INSTANCE = "INV-25@POST /api/v1/bookings/{booking_id}/refunds"


def developer(orch, delay: float) -> None:
    """The CI/CD side: the fix, a release with a new endpoint, then a release that undoes a fix."""
    wait_cycles(orch, 1)
    say("developer", f"fix ready; deploying v1.1.0 in {delay:.0f}s")
    time.sleep(delay)
    deploy("v1.1.0", "fixed", reset=False)
    say("developer", "v1.1.0 deployed (every planted bug fixed)")
    wait_cycles(orch, 2)
    deploy("v1.2.0", "vulnerable", reset=False, patched=tuple(BUG_IDS + LOGIC_BUG_IDS + BRIEF_BUG_IDS + INVENTORY_BUG_IDS),
           features=FEATURE)
    say("developer", "v1.2.0 deployed: new GET /api/v1/bookings/{id}/documents and GET /api/v1/agency/notices "
        "(each has a planted bug)")
    wait_cycles(orch, 3)
    deploy("v1.3.0", "vulnerable", reset=False,
           patched=tuple(b for b in BUG_IDS if b != "S08") + ("S29", "S41", *BRIEF_BUG_IDS, *INVENTORY_BUG_IDS,
                                                               *(b for b in LOGIC_BUG_IDS if b != "S33")),
           features=FEATURE)
    say("developer", "v1.3.0 deployed: documents and notices fixed, but a refactor brought S08 back and put a payment "
        "provider call between the refund checks and the write (S33)")
    wait_cycles(orch, 4)
    orch.stop("demo: every scripted deploy was processed")


def out_of_scope_attempt(orch, shown: dict) -> None:
    """After the first deploy, ask the gateway for a host outside the scope (TEST-NET-3, never
    routable). The gateway must refuse it before any connection; the refusal is on the audit chain."""
    wait_cycles(orch, 1)
    try:
        orch.gw.send("GET", "http://203.0.113.10/admin", actor=OPERATOR,
                     purpose="demo: deliberate out-of-scope request; the gateway must refuse it")
        shown["out_of_scope"] = "SENT (this must never happen)"
    except GatewayError as exc:
        shown["out_of_scope"] = f"refused: {type(exc).__name__}"
        say("safety", f"deliberate out-of-scope request refused by the gateway ({type(exc).__name__})")


def kill_and_release(orch, shown: dict, pace: float) -> None:
    """During the v1.3.0 regression sweep the operator presses the kill switch, then releases it by
    name; the run resumes with the deploy that is live."""
    while not (orch.cycles >= 3 and orch.state == "RETESTING"):
        time.sleep(0.05)
    orch.gw.killswitch.engage("demo: operator pressed the kill switch", by=OPERATOR)
    say("operator", "kill switch ENGAGED")
    while orch.state != "PAUSED_SAFETY":
        time.sleep(0.05)
    time.sleep(1.0 + pace * 2)
    orch.gw.killswitch.human_release(OPERATOR)
    shown["kill"] = f"engaged and released by {OPERATOR}; run resumed"
    say("operator", "kill switch released; the run resumes")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manual", action="store_true", help="no scripted operator; use the UI")
    ap.add_argument("--keep-alive", action="store_true", help="keep the UI up after the run")
    ap.add_argument("--ui-port", type=int, default=8001)
    ap.add_argument("--pace", type=float, default=0.0,
                    help="seconds the scripted operator waits before each approval (use ~1 for a video)")
    args = ap.parse_args()

    out = ROOT / "out"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    os.chdir(ROOT)
    gen_data.main()
    env = {**os.environ, "PREFLIGHT_OUT": str(out)}
    procs = [
        subprocess.Popen([sys.executable, "-m", "uvicorn", "target.app:app", "--host", "127.0.0.1",
                          "--port", "8000", "--log-level", "warning"]),
        subprocess.Popen([sys.executable, "-m", "uvicorn", "preflight.ui.server:app", "--host",
                          "127.0.0.1", "--port", str(args.ui_port), "--log-level", "warning"], env=env),
    ]
    code = 1
    try:
        wait_up(f"{TARGET}/_version")
        wait_up(f"http://127.0.0.1:{args.ui_port}/api/state")
        say("ui", f"control room: http://127.0.0.1:{args.ui_port}")
        deploy("v1.0.0", "vulnerable", reset=True)
        say("ci", "simulated deploy: v1.0.0")

        orch = build(ROOT / "demo" / "config.yaml")
        stop, counts = threading.Event(), {"approved": 0, "plans": 0, "reviewed": 0}
        if not args.manual:
            threading.Thread(target=operator, args=(out, stop, counts, args.pace), daemon=True).start()
            say("operator", f"scripted stand-in for the human is '{OPERATOR}' (use --manual to decide yourself)")
        threading.Thread(target=developer, args=(orch, 3 + args.pace * 4), daemon=True).start()
        shown: dict[str, str] = {}
        threading.Thread(target=out_of_scope_attempt, args=(orch, shown), daemon=True).start()
        if not args.manual:
            threading.Thread(target=kill_and_release, args=(orch, shown, args.pace), daemon=True).start()

        t0 = time.time()
        result = orch.run()
        elapsed = time.time() - t0
        stop.set()

        collect(out, DEPLOYS, elapsed, result)
        res = score(out)
        if res["ground_truth"]:
            write_report(res)
        saf = orch.safety_summary()
        tickets = orch.tickets.all()
        resolved = sum(1 for t in tickets if t["status"] == "Resolved")
        false_positives = clean_build_findings(orch.sweeps, DEPLOYS)
        new_endpoint = [t["invariant_id"] for t in tickets if t["opened_on_version"] == "v1.2.0"]
        reopened = sorted(t["invariant_id"] for t in tickets if t["status"] == "Reopened")
        new_on_v13 = sorted(t["invariant_id"] for t in tickets if t["opened_on_version"] == "v1.3.0")
        print("\n=== SCOREBOARD " + "=" * 52)
        print(f" result                         {result} in {elapsed:.0f}s (limit 300s)")
        if res["ground_truth"]:
            print(f" seeded issues found            {res['found']} / {res['total']}  ({', '.join(res['found_ids'])})")
        else:
            print(" seeded issues found            not scored: seeds/seeds.yaml (private) is absent")
        print(f" findings / tickets resolved    {len(tickets)} / {resolved}")
        print(f" reviewed by a named human      {counts['reviewed']} high/critical findings confirmed by "
              f"{OPERATOR}; {sum(1 for t in tickets if t['status'] == 'Rejected')} rejected"
              f" | exports: {len(list((out / 'exports').glob('*.json')))} files in out/exports/")
        print(f" new endpoint caught on v1.2.0  {', '.join(new_endpoint) or 'NO'}")
        print(f" regression reopened on v1.3.0  {', '.join(reopened) or 'NO'} (open until the next fix)")
        print(f" new race caught on v1.3.0      {', '.join(new_on_v13) or 'NO'}")
        print(f" false positives (fixed build)  {false_positives}")
        print(f" deploy -> first proof          {res['deploy_to_first_proof_s']} s")
        print(f" requests sent / held           {saf['requests_sent']} / {saf['held_for_approval']}"
              f" (single approvals by {OPERATOR}: {counts['approved']}, plan approvals: {counts['plans']})")
        print(f" approval clicks before / after {saf['reserved_sent']} / {saf['approval_clicks']}"
              f"  (before: one per reserved request sent; after: {saf['plan_approval_clicks']} plan +"
              f" {saf['single_approval_clicks']} single; {saf['plan_approvals_used']} requests covered by plans)")
        print(f" out-of-scope requests sent     {saf['out_of_scope_sent']}"
              f" (deliberate attempt: {shown.get('out_of_scope', 'not made')})")
        print(f" kill switch                    {shown.get('kill', 'not used (--manual)')}")
        print(f" audit chain valid              {saf['audit_chain_ok']} ({saf['audit_entries']} entries)")
        inv = orch.rs.data.get("inventory_summary") or {}  # Issue 8: out/inventory.md
        print(f" API inventory                  {', '.join(f'{k} {v}' for k, v in inv.get('labels', {}).items())}"
              f"; hosts found, not tested: {', '.join(inv.get('hosts_not_tested', [])) or 'none'}")
        report = "docs/BENCHMARKS.md" if res["ground_truth"] else "docs/BENCHMARKS.md (committed; not rewritten)"
        print(f" tickets: out/tickets/*.md  | report: {report}  | audit: out/audit.jsonl")
        print(" metrics: out/metrics.json   | compare runs: make bench-perf")
        # expected end state: the new endpoint's bug was caught on v1.2.0 and fixed on v1.3.0; the S08 refund
        # check is open again and the S33 race is newly open, because v1.3.0 brought both in
        ok = (result == "stopped" and bool(new_endpoint) and reopened == ["INV-01"]
              and new_on_v13 == [RACE_INSTANCE] and resolved == len(tickets) - 2
              and saf["out_of_scope_sent"] == 0
              and shown.get("out_of_scope", "").startswith("refused") and saf["audit_chain_ok"]
              and false_positives == 0 and (args.manual or "kill" in shown) and elapsed < 300
              and (args.manual or saf["approval_clicks"] < saf["reserved_sent"]))
        print(" DEMO " + ("PASSED" if ok else "FAILED"))
        code = 0 if ok else 1
        if args.keep_alive:
            say("ui", f"still serving http://127.0.0.1:{args.ui_port} ; Ctrl-C to stop")
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
