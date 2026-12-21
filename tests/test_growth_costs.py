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
