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
              "reject_invariant", "_decide"}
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
