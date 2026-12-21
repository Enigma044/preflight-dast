"""Build-failing guard: agent code must not approve actions or release the kill switch."""

import ast
import re
import shutil
from pathlib import Path

import httpx
import pytest

from preflight.safety.approval import ApprovalQueue
from preflight.safety.gateway import ApprovalRequired, Gateway, ScopeViolation

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "preflight"
HUMAN_ONLY = {"approve", "deny", "human_release", "confirm_invariants", "confirm_low_confidence",
              "reject_invariant", "_decide", "review_finding", "accept_risk", "record_review",
              "record_accepted_risk"}
SHORTCUT = re.compile(r"auto[_-]?(approv|confirm|releas)|(skip|bypass|disable|no)[_-]?approval|"
                      r"approve[_-]?all|demo[_-]?operator", re.IGNORECASE)
ALLOWED = {PKG / "safety" / "approval.py", PKG / "safety" / "killswitch.py",
           PKG / "discovery" / "rulebook.py"}
ALLOWED_DIRS = {PKG / "ui"}  # operator UI: a human clicks the button


def human_calls(source: str) -> list[str]:
    """Any use of a human-only function: called, passed around, imported or looked up by name."""
    found = []
    for n in ast.walk(ast.parse(source)):
        if isinstance(n, ast.Attribute) and n.attr in HUMAN_ONLY:
            found.append(n.attr)
        elif isinstance(n, ast.ImportFrom):
            found += [a.name for a in n.names if a.name in HUMAN_ONLY]
        elif isinstance(n, ast.Call) and getattr(n.func, "id", "") == "getattr":
            found += [a.value for a in n.args if isinstance(a, ast.Constant) and a.value in HUMAN_ONLY]
    return found


def shortcuts(source: str) -> list[str]:
    """Identifiers and strings (docstrings excluded) that look like a switch for skipping a human."""
    tree = ast.parse(source)
    docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    names = [getattr(n, f) for n in ast.walk(tree) for f in ("id", "attr", "arg", "name")
             if isinstance(getattr(n, f, None), str)]
    names += [n.value for n in ast.walk(tree)
              if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]
    return [n for n in names if SHORTCUT.search(n)]


def test_no_auto_approve_or_release():
    bad = {}
    for p in PKG.rglob("*.py"):
        if p in ALLOWED or any(d in p.parents for d in ALLOWED_DIRS):
            continue
        if calls := human_calls(p.read_text("utf-8")):
            bad[str(p.relative_to(ROOT))] = calls
    assert not bad, f"agent code calls human-only actions: {bad}"


def test_no_shortcut_switch_in_code_or_policy():
    bad = {str(p.relative_to(ROOT)): v for p in PKG.rglob("*.py") if (v := shortcuts(p.read_text("utf-8")))}
    assert not bad, f"approval shortcut: {bad}"
    assert not [p.name for p in PKG.rglob("*.yaml") if SHORTCUT.search(p.read_text("utf-8"))]
    assert shortcuts("if cfg.auto_approve: pass") and shortcuts("os.environ.get('SKIP_APPROVAL')")


def test_ui_decisions_need_a_post_with_a_name():
    """The UI may decide, but only inside a POST handler that takes the person's name."""
    tree = ast.parse((PKG / "ui" / "server.py").read_text("utf-8"))
    deciding = [f for f in ast.walk(tree)
                if isinstance(f, ast.FunctionDef) and human_calls(ast.unparse(f.body))]
    assert len(deciding) >= 3
    for fn in deciding:
        assert any(ast.unparse(d).startswith("app.post(") for d in fn.decorator_list), fn.name
        assert "_human(who)" in ast.unparse(fn), fn.name


def _gateway(policy, tmp_path):
    sent = []

    def handler(request):
        sent.append(request)
        return httpx.Response(200, json={})

    return Gateway(out_dir=tmp_path / "out", scope_path=policy / "scope.yaml",
                   limits_path=policy / "limits.yaml", reserved_path=policy / "reserved_actions.yaml",
                   transport=httpx.MockTransport(handler)), sent


def test_waiting_and_retrying_never_becomes_approval(policy, tmp_path):
    gw, sent = _gateway(policy, tmp_path)
    aid = None
    for _ in range(5):
        with pytest.raises(ApprovalRequired) as held:
            gw.send("POST", "http://127.0.0.1:8000/b/1/refunds", json_body={"amount": 1}, approval_id=aid)
        aid = held.value.approval_id
    assert sent == [] and gw.approvals.get(aid)["status"] == "pending"


def test_an_unsigned_approval_record_is_not_an_approval(policy, tmp_path):
    gw, sent = _gateway(policy, tmp_path)
    url = "http://127.0.0.1:8000/b/1/refunds"
    with pytest.raises(ApprovalRequired) as held:
        gw.send("POST", url, json_body={})
    queue = ApprovalQueue(tmp_path / "out" / "approvals.json")
    for signer in (None, "", "agent", "preflight-bot"):  # status flipped on disk without a person
        items = queue._load()
        items[held.value.approval_id].update(status="approved", decided_by=signer)
        queue._save(items)
        with pytest.raises(ApprovalRequired):
            gw.send("POST", url, json_body={}, approval_id=held.value.approval_id)
    assert sent == []


def test_agent_cannot_reach_the_page_where_humans_approve(policy, tmp_path):
    gw, sent = _gateway(policy, tmp_path)
    with pytest.raises(ScopeViolation):
        gw.send("POST", "http://127.0.0.1:8001/api/approvals/apr-1/approve", json_body={"by": "alice"})
    assert sent == []


def test_every_shipped_rule_still_holds_its_action(tmp_path):
    from tests.conftest import SAFETY

    d = tmp_path / "shipped"
    shutil.copytree(SAFETY, d, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    gw, sent = _gateway(d, tmp_path)
    for method, path in (("POST", "/b/1/pay"), ("POST", "/b/1/cancel"), ("POST", "/b/1/refunds"),
                         ("PATCH", "/users/u1"), ("POST", "/webhooks/supplier")):
        with pytest.raises(ApprovalRequired):
            gw.send(method, "http://127.0.0.1:8000" + path, json_body={})
    assert sent == []


def test_checker_catches_calls():
    assert human_calls("decide = queue.approve\ndecide('x', 'me')")
    assert human_calls("getattr(queue, 'approve')('x', 'me')")
    assert human_calls("queue.deny('x', 'me')")
    assert human_calls("queue._decide('x', 'me', 'approved', '')")
    assert human_calls("queue.approve('x', 'me')")
    assert human_calls("ks.human_release('me')")
    assert human_calls("book.confirm_invariants('me')")
    assert human_calls("book.confirm_low_confidence('INV-08', 'me')")
    assert not human_calls("queue.pending()")


# -- plan approvals: agent code may ask for one and use it, never grant, widen or extend it ----------------
HUMAN_SIDE = {PKG / "safety", PKG / "ui"}
CHAIN_ONLY = {"human_decision", "plan_approval_requested", "plan_approval_used", "plan_approval_closed"}


def chain_writes(source: str) -> list[str]:
    """Audit events only the safety layer or the human side may write: a forged grant or a forged use."""
    found = []
    for n in ast.walk(ast.parse(source)):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "append"
                and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value in CHAIN_ONLY):
            found.append(n.args[0].value)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and "approvals.json" in n.value:
            found.append(n.value)  # the approval files are written by safety code only
    return found


def test_agent_code_cannot_forge_a_grant_or_write_the_approval_files():
    bad = {str(p.relative_to(ROOT)): v for p in PKG.rglob("*.py")
           if not any(d in p.parents for d in HUMAN_SIDE) and (v := chain_writes(p.read_text("utf-8")))}
    assert not bad, f"agent code writes human decisions, plan approval events or approval files: {bad}"
    assert chain_writes("log.append('human_decision', action='approve_plan')")
    assert chain_writes("Path('out/plan_approvals.json').write_text('{}')")
    assert not chain_writes("log.append('agent_action', action='plan_checks')")


def test_agent_code_cannot_widen_a_plan_approval(policy, tmp_path):
    import inspect

    from preflight.safety.approval import PlanApprovals
    from preflight.safety.audit import AuditLog

    # the only ways to change a plan approval: a person decides it (no binding argument), or it is narrowed
    public = {n for n, _ in inspect.getmembers(PlanApprovals, inspect.isfunction) if not n.startswith("_")}
    assert public == {"request", "get", "pending", "refusal", "use", "close", "approve", "deny"}
    assert list(inspect.signature(PlanApprovals.approve).parameters) == ["self", "approval_id", "approver"]
    assert list(inspect.signature(PlanApprovals.deny).parameters) == ["self", "approval_id", "approver",
                                                                      "reason"]

    gw, sent = _gateway(policy, tmp_path)
    ask = {"plan": "INV-01", "version": "v1", "check": "CHK-01 refund_bound", "label": "refund bound",
           "endpoints": [{"method": "POST", "template": "/b/{id}/refunds"}], "personas": ["acme_admin"],
           "budget": 1}
    rec = gw.request_plan_approval(**ask)
    PlanApprovals(gw.plan_approvals.path).approve(rec["id"], "Priya Shah")
    url = "http://127.0.0.1:8000/b/1/refunds"
    gw.send("POST", url, json_body={}, actor="acme_admin", plan="INV-01", plan_approval_id=rec["id"])

    # asking again for more (another persona, a bigger budget, a longer life) files a NEW request a person
    # has to decide; the granted one is unchanged and covers nothing more
    wider = gw.request_plan_approval(**{**ask, "personas": ["acme_admin", "beta_agent"], "budget": 500})
    assert wider["id"] != rec["id"] and wider["status"] == "pending"
    assert wider["binding"]["budget"] == 12 and wider["binding"]["ttl_s"] <= 900  # capped all the same
    for actor in ("acme_admin", "beta_agent"):
        for pid in (rec["id"], wider["id"]):
            with pytest.raises(ApprovalRequired):
                gw.send("POST", url, json_body={}, actor=actor, plan="INV-01", plan_approval_id=pid)

    # widening the granted record on disk is tampering: the kill switch stops everything
    second = gw.request_plan_approval(**{**ask, "plan": "INV-05"})
    PlanApprovals(gw.plan_approvals.path).approve(second["id"], "Priya Shah")
    items = gw.plan_approvals._load()
    items[second["id"]]["binding"]["personas"] = ["acme_admin", "beta_agent"]
    gw.plan_approvals._save(items)
    from preflight.safety.killswitch import KillSwitchEngaged

    with pytest.raises(KillSwitchEngaged):
        gw.send("POST", url, json_body={}, actor="beta_agent", plan="INV-05", plan_approval_id=second["id"])
    assert len(sent) == 1
    grants = [e for e in AuditLog.iter_entries(gw.audit.path)
              if e["event"] == "human_decision" and e["data"]["action"] == "approve_plan"]
    assert [g["data"]["by"] for g in grants] == ["Priya Shah", "Priya Shah"]


def test_an_agent_named_signer_cannot_grant_a_plan(policy, tmp_path):
    from preflight.safety.approval import PlanApprovals

    gw, sent = _gateway(policy, tmp_path)
    rec = gw.request_plan_approval(plan="INV-01", version="v1", check="c", label="l", personas=["a"],
                                   budget=1, endpoints=[{"method": "POST", "template": "/b/{id}/refunds"}])
    for signer in ("", "agent", "preflight-bot", "orchestrator", "system"):
        with pytest.raises(PermissionError):
            PlanApprovals(gw.plan_approvals.path).approve(rec["id"], signer)
    assert PlanApprovals(gw.plan_approvals.path).get(rec["id"])["status"] == "pending" and sent == []
