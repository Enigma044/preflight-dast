"""Issue 3: costs that used to grow with the size of the run. Each test counts work (edges or steps read,
keys scanned) rather than timing it, so it is exact on any machine; ``python -m bench.micro`` has the
timings."""

import random
import re

import pytest

from bench.micro import synthetic_graph
from preflight.knowledge.builder import Evidence, build_graph
from preflight.knowledge.graph import Edges, KnowledgeGraph, merge
from preflight.knowledge.policy import load_policy
from preflight.recon.api_map import ApiMap, current_version, current_versions
from preflight.recon.har_parser import Step, add_to_map


# -- knowledge graph ----------------------------------------------------------------------------------
def _brute_out(g, src, kind=None):
    keys = sorted((d, k) for (s, k, d) in dict.keys(g.edges) if s == src and kind in (None, k))
    return [(d, g.edges[(src, k, d)]) for d, k in keys]


def _brute_into(g, dst, kind=None):
    keys = sorted((s, k) for (s, k, d) in dict.keys(g.edges) if d == dst and kind in (None, k))
    return [(s, g.edges[(s, k, dst)]) for s, k in keys]


def test_the_edge_index_follows_every_way_of_changing_the_edges():
    g = synthetic_graph(30)
    nodes = list(g.nodes)
    rng = random.Random(7)
    for step in range(400):
        key = (rng.choice(nodes), rng.choice(["uses", "denied", "has_param"]), rng.choice(nodes))
        op = step % 6
        if op == 0:
            g.edges[key] = {"n": step}
        elif op == 1:
            g.edges.setdefault(key, {"n": step})
        elif op == 2:
            g.edges.pop(key, None)
        elif op == 3 and key in g.edges:
            del g.edges[key]
        elif op == 4:
            g.edges.update({key: {"n": step}})
        elif op == 5 and len(g.edges) > 50:
            g.edges.popitem()
    for n in nodes:
        assert g.out(n) == _brute_out(g, n) and g.into(n) == _brute_into(g, n)
        assert g.out(n, "has_param") == _brute_out(g, n, "has_param")
    by_src = {}
    for key in g.edges:
        by_src.setdefault(key[0], set()).add(key)
    assert g.edges.by_src == by_src  # nothing stale left behind
    g.edges.clear()
    assert not g.edges.by_src and not g.edges.by_dst and g.out(nodes[0]) == []


def test_any_edge_map_given_to_a_graph_is_indexed():
    g = synthetic_graph(3)
    plain = dict(g.edges)
    copy = KnowledgeGraph(nodes=dict(g.nodes), edges=plain)
    assert isinstance(copy.edges, Edges)
    copy.edges = {k: v for k, v in plain.items() if k[1] != "uses"}  # assigned later: indexed too
    assert isinstance(copy.edges, Edges) and copy.into(next(iter(copy.of_kind("endpoint"))), "uses") == []
    assert type(g.edges.copy()) is dict and g.edges == plain


class CountingEdges(Edges):
    """Counts the passes over every edge."""

    scans = 0

    def items(self):
        CountingEdges.scans += 1
        return super().items()

    def __iter__(self):
        CountingEdges.scans += 1
        return super().__iter__()


@pytest.mark.parametrize("endpoints", [50, 400])
def test_a_merge_reads_each_endpoints_own_edges_not_every_edge_per_endpoint(endpoints):
    stored = merge(None, synthetic_graph(endpoints), "v1", active=True)
    current = synthetic_graph(endpoints)
    for n in current.of_kind("endpoint").values():  # a passive pass: active evidence is carried forward
        n.update(needs_auth=None, auth_basis=None, allowed_methods=None)
    current.edges = {k: v for k, v in current.edges.items() if k[1] not in ("can_call", "denied")}
    stored.edges = CountingEdges(stored.edges)
    CountingEdges.scans = 0
    merged = merge(stored, current, "v2", active=False)
    assert CountingEdges.scans <= 3  # the old out()/into() read every edge for each endpoint, ~3 times
    first = next(iter(current.of_kind("endpoint")))
    carried = merged.into(first, "can_call")
    assert carried and all(a["observed_in"] == "v1" for _, a in carried)


# -- builder ------------------------------------------------------------------------------------------
class CountingSteps(list):
    passes = 0

    def __iter__(self):
        CountingSteps.passes += 1
        return super().__iter__()


def _steps(endpoints, per_endpoint=4):
    out = []
    for i in range(endpoints * per_endpoint):
        e = i % endpoints
        template = f"/api/v1/area{e // 20}/things{e}/{{thing_id}}"
        out.append(Step(idx=i, method="GET", path=template.replace("{thing_id}", f"TH-{i}"),
                        template=template, query={}, body=None, status=200, resp={"id": f"TH-{i}"},
                        session="a@acme.test", role="agent", tenant_id="T1", has_auth=True))
    return out


@pytest.mark.parametrize("endpoints", [20, 300])
def test_building_the_graph_reads_the_recorded_steps_a_fixed_number_of_times(endpoints):
    steps = CountingSteps(_steps(endpoints))
    amap = ApiMap()
    add_to_map(amap, list(steps))
    CountingSteps.passes = 0
    g = build_graph(Evidence(amap, steps=steps), load_policy())
    assert CountingSteps.passes <= 6  # it used to read every step again for each endpoint
    node = g.nodes["endpoint:GET /api/v1/area0/things0/{thing_id}"]
    assert node["needs_auth"] is True and node["auth_basis"] == "har"


# -- current API versions -------------------------------------------------------------------------------
def test_current_versions_agrees_with_current_version_for_every_key():
    rng = random.Random(3)
    keys = {"POST /webhooks/supplier", "POST /webhooks/supplier/v1", "GET /v1", "GET /", "GET /api/v2"}
    for _ in range(400):
        method = rng.choice(["GET", "POST"])
        segs = [rng.choice(["api", "x", "y", "v0", "v1", "v2", "v10", "{id}", "items"])
                for _ in range(rng.randint(1, 4))]
        keys.add(f"{method} /{'/'.join(segs)}")
    got = current_versions(keys)
    assert got == {k: current_version(k, keys) for k in keys}
    assert got["POST /webhooks/supplier/v1"] == "POST /webhooks/supplier"
    assert any(v for v in got.values()) and any(re.search(r"/v\d", k) and v is None for k, v in got.items())


# -- redaction ----------------------------------------------------------------------------------------
def _counting_scrub(monkeypatch):
    from preflight.safety import redaction

    calls = []
    real = redaction.scrub

    def scrub(text):
        calls.append(text)
        return real(text)
    monkeypatch.setattr(redaction, "scrub", scrub)
    return calls


def test_only_the_part_of_a_body_the_log_keeps_is_redacted(monkeypatch):
    import json

    from bench.micro import response_body
    from preflight.safety import redaction

    redaction.learn("tok_" + "a1" * 20)
    body = response_body(100)  # about 28,000 characters, 1,000 of which are kept
    full = json.dumps(redaction.redact_json(json.loads(body)), separators=(",", ":"))
    calls = _counting_scrub(monkeypatch)
    out = redaction.redact_text(body)
    assert out == full[:1000] + "...[truncated]"  # the same first 1,000 characters as redacting it all
    assert len(calls) < 60  # strings scanned: the first few items, not all 100 items' 700 strings
    short = json.dumps({"passport": "Z1234567", "note": "ok"})
    assert redaction.redact_text(short) == json.dumps(redaction.redact_json(json.loads(short)),
                                                     separators=(",", ":"))


def test_a_cut_body_keeps_every_rule_on_the_part_that_is_kept():
    import json

    from preflight.safety import redaction

    secret = "tok_" + "b2" * 20
    redaction.learn(secret)
    items = [{"passport": f"P{i:07d}", "token": "x" * 10, "note": f"see {secret}",
              "card": "4111 1111 1111 1111"} for i in range(200)]
    for limit in (40, 300, 1000, 5000):
        out = redaction.redact_text(json.dumps({"items": items}), limit)
        assert out.endswith("...[truncated]") and len(out) <= limit + len("...[truncated]")
        assert "P000" not in out and secret not in out and "x" * 10 not in out and "4111 1111" not in out


def test_the_audit_log_does_not_scan_a_redacted_body_twice_unless_something_new_was_learned(tmp_path,
                                                                                            monkeypatch):
    from preflight.safety import redaction
    from preflight.safety.audit import AuditLog

    log = AuditLog(tmp_path / "audit.jsonl")
    body = redaction.redact_text('{"note": "hello there, nothing secret"}')
    calls = _counting_scrub(monkeypatch)
    log.append("response", body=body, detail="free text the caller did not redact")
    assert calls == ["free text the caller did not redact"]  # the body was not scanned again
    late = "late-secret-value-0001"
    stale = redaction.redact_text(f'{{"note": "{late}"}}')  # redacted before the value was known
    redaction.learn(late)
    rec = log.append("response", body=stale)
    assert late not in rec["data"]["body"] and late not in log.path.read_text()


def test_audit_entries_are_normalised_exactly_like_a_json_round_trip():
    import enum
    import json
    from pathlib import Path

    from preflight.safety.audit import _plain

    class Colour(enum.StrEnum):
        RED = "red"

    class Level(enum.IntEnum):
        HIGH = 3

    data = {"a": (1, 2.5, None), 1: True, 2.5: "x", None: [Path("/tmp/x"), {"k": Colour.RED}],
            False: Level.HIGH, "s": {1}, "nested": [[{"z": (Path("p"),)}]]}
    assert _plain(data) == json.loads(json.dumps(data, default=str))
    assert json.dumps(_plain(data)) == json.dumps(json.loads(json.dumps(data, default=str)))
    with pytest.raises(TypeError):
        _plain({(1, 2): "tuple keys are not JSON"})


# -- gateway ------------------------------------------------------------------------------------------
def test_used_idempotency_keys_and_kept_responses_stay_bounded(policy, tmp_path, monkeypatch):
    from preflight.safety import gateway
    from preflight.safety.errors import DuplicateRequest
    from tests.test_gateway import BASE, make

    monkeypatch.setattr(gateway, "KEYS_MAX", 50)
    monkeypatch.setattr(gateway, "REPLAY_CACHE", 5)
    gw, seen, _ = make(policy, tmp_path)
    for i in range(120):
        gw.send("POST", f"{BASE}/api/v1/holds", json_body={"n": i}, idempotency_key=f"key-{i:08d}")
    assert len(gw._keys) == 50 and next(iter(gw._keys)) == "key-00000070"  # the oldest were forgotten
    assert sum(a.response is not None for a in gw._keys.values()) == 5  # only the newest responses kept
    assert gw.send("POST", f"{BASE}/api/v1/holds", json_body={"n": 119},
                   idempotency_key="key-00000119").replayed  # a recent key still replays
    with pytest.raises(DuplicateRequest):  # and still refuses a different request under it
        gw.send("POST", f"{BASE}/api/v1/holds", json_body={"n": 0}, idempotency_key="key-00000119")
    with pytest.raises(DuplicateRequest):  # a used key whose response was dropped is never sent again
        gw.send("POST", f"{BASE}/api/v1/holds", json_body={"n": 100}, idempotency_key="key-00000100")
    assert len(seen) == 120


def test_releasing_a_key_does_not_scan_every_key(policy, tmp_path):
    from tests.test_gateway import BASE, make

    gw, _, _ = make(policy, tmp_path)

    class Counting(type(gw._keys)):
        scans = 0

        def values(self):
            Counting.scans += 1
            return super().values()

    gw._keys = Counting(gw._keys)
    for i in range(30):
        gw.send("GET", f"{BASE}/a", idempotency_key=f"key-{i:08d}")
    assert Counting.scans == 0  # it used to list every answered key on each release


def test_a_request_waiting_for_a_token_holds_no_concurrency_slot(policy, tmp_path):
    from tests.test_gateway import BASE, make

    text = (policy / "limits.yaml").read_text().replace("max_concurrency: 2", "max_concurrency: 1")
    (policy / "limits.yaml").write_text(text)
    gw, _, clock = make(policy, tmp_path)
    slots = gw._channels["target"].slots
    free_while_waiting = []
    real_sleep = gw._sleep

    def sleep(s):  # called only while a request waits for its token
        acquired = slots.acquire(blocking=False)
        free_while_waiting.append(acquired)
        if acquired:
            slots.release()
        real_sleep(s)

    gw._sleep = sleep
    for _ in range(gw.limits.burst + 3):
        gw.send("GET", f"{BASE}/a")
    assert free_while_waiting and all(free_while_waiting)


def test_the_gateway_reads_the_audit_log_once_at_start(policy, tmp_path, monkeypatch):
    from preflight.safety import audit
    from preflight.safety.gateway import Gateway
    from tests.test_gateway import BASE, make

    gw, _, _ = make(policy, tmp_path)
    for _ in range(5):
        gw.send("GET", f"{BASE}/a")
    gw.close()
    reads = []
    real = audit.ChainReader.follow

    def follow(self, watch=()):
        if self.offset == 0:
            reads.append(self.path.name)
        return real(self, watch)
    monkeypatch.setattr(audit.ChainReader, "follow", follow)
    again = Gateway(out_dir=tmp_path / "out", scope_path=policy / "scope.yaml",
                    limits_path=policy / "limits.yaml", reserved_path=policy / "reserved_actions.yaml")
    assert reads == ["audit.jsonl"]  # verified and read for approvals in one pass (it was two)
    again.close()
