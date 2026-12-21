"""Micro-benchmarks for the costs that grow during a long run (Issue 3). No network, no demo.

    python -m bench.micro                       # every benchmark, median and p95 in milliseconds
    python -m bench.micro --repeat 50 --json out-perf/micro.json

* ``redaction``: what the gateway spends logging one 100-item JSON response (redacting the body, then
  ``AuditLog.append``) with 3,000 learned secret values. The disk syncs are I/O, not redaction, and are
  left out.
* ``graph_merge``: merging a 600-endpoint knowledge graph into the stored one (passive pass, so active
  evidence is carried forward for every endpoint).
* ``graph_build``: building the graph of 600 endpoints from 3,000 recorded journey steps.
* ``gateway_keys``: one idempotency-key reservation and release with 20,000 keys already used.

Each benchmark runs ``--repeat`` times after one warm-up; the numbers are wall-clock milliseconds.
"""

from __future__ import annotations

import argparse
import json
import math
import secrets
import statistics
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROLES = ("admin", "agent", "sub_agent", "finance", "support")


def _spread(samples: list[float]) -> dict[str, float]:
    xs = sorted(samples)
    return {"median_ms": round(statistics.median(xs), 3), "p95_ms": round(xs[max(0, math.ceil(0.95 * len(xs)) - 1)], 3),
            "min_ms": round(xs[0], 3), "max_ms": round(xs[-1], 3), "n": len(xs)}


def _time(fn: Callable[[], Any], repeat: int) -> dict[str, float]:
    fn()  # warm-up: a one-off preparation (a compiled pattern, an index) is not what is measured
    samples = []
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t) * 1000)
    return _spread(samples)


# -- redaction -------------------------------------------------------------------------------------
def response_body(items: int = 100) -> str:
    """A bookings list like the target's, with personal fields the redactor has to mask."""
    return json.dumps({"items": [
        {"id": f"BK-{3000 + i}", "tenant_id": "T1", "status": "paid", "amount": 1200 + i,
         "customer": {"name": f"Traveller {i}", "email": f"t{i}@cust.test", "phone": "+91 98765 43210",
                      "passport": f"Z{i:07d}"},
         "segments": [{"from": "DEL", "to": "JAI", "fare_class": "Y"}], "note": "window seat please"}
        for i in range(items)]})


def bench_redaction(repeat: int, learned: int = 3000) -> dict[str, float]:
    from unittest import mock

    from preflight.safety import audit, redaction

    redaction.forget_all()
    for _ in range(learned // 3):  # each value is learned in three forms (as is, JSON, URL)
        redaction.learn("tok_" + secrets.token_hex(20))
    body = response_body()
    with tempfile.TemporaryDirectory() as d, mock.patch.object(audit.os, "fsync", lambda fd: None), \
            mock.patch.object(audit, "replace_file", lambda path, text: None):
        log = audit.AuditLog(Path(d) / "audit.jsonl")

        def once() -> None:  # what Gateway._transmit does with a response
            log.append("response", id="req-000001", status=200, elapsed_ms=3.0, bytes=len(body),
                       truncated=False, headers=redaction.redact_headers({"content-type": "application/json"}),
                       body=redaction.redact_text(body))
        result = _time(once, repeat)
    redaction.forget_all()
    return result


# -- knowledge graph ---------------------------------------------------------------------------------
def synthetic_graph(endpoints: int = 600, version: str = "v1") -> Any:
    """A graph shaped like the builder's: endpoints with parameters, a login requirement, roles that may
    or may not call them, tenants that use them."""
    from preflight.knowledge.graph import KnowledgeGraph

    g = KnowledgeGraph()
    for r in ROLES:
        g.node("role", r)
    for t in ("T1", "T2"):
        g.node("tenant", t)
    for i in range(endpoints):
        method = ("GET", "POST", "PATCH")[i % 3]
        path = f"/api/v1/area{i // 20}/things{i}/{{thing_id}}"
        nid = g.node("endpoint", f"{method} {path}", method=method, path=path, sources=["js", "har"],
                     needs_auth=True, auth_basis="anonymous_probe", allowed_methods=[method, "OPTIONS"],
                     response_fields=["id", "status", "tenant_id"], roles_allowed=[], roles_denied=[])
        g.edge(nid, "requires", g.node("auth", "session"), basis="anonymous_probe")
        for loc, name in (("path", "thing_id"), ("query", "page"), ("body", "note")):
            pid = g.node("parameter", f"{method} {path}#{loc}.{name}", location=loc, param=name, type="string",
                         sensitive=False, examples=[])
            g.edge(nid, "has_param", pid)
        for j, r in enumerate(ROLES):
            g.edge(f"role:{r}", "can_call" if (i + j) % 2 else "denied", nid, basis=["crawl"], status=403)
        g.edge("tenant:T1", "uses", nid, basis=["har"])
    return g


def bench_graph_merge(repeat: int, endpoints: int = 600) -> dict[str, float]:
    from preflight.knowledge.graph import merge

    stored = merge(None, synthetic_graph(endpoints), "v1", active=True)
    current = synthetic_graph(endpoints)
    for n in current.of_kind("endpoint").values():  # a passive pass: the active evidence is carried
        n.update(needs_auth=None, auth_basis=None, allowed_methods=None)
    current.edges = {k: v for k, v in current.edges.items() if k[1] not in ("can_call", "denied")}
    return _time(lambda: merge(stored, current, "v2", active=False), repeat)


def bench_graph_build(repeat: int, endpoints: int = 600, steps: int = 3000) -> dict[str, float]:
    from preflight.knowledge.builder import Evidence, build_graph
    from preflight.knowledge.policy import load_policy
    from preflight.recon.api_map import ApiMap
    from preflight.recon.har_parser import Step, add_to_map

    all_steps = []
    for i in range(steps):
        e = i % endpoints
        method = ("GET", "POST", "PATCH")[e % 3]
        template = f"/api/v1/area{e // 20}/things{e}/{{thing_id}}"
        all_steps.append(Step(idx=i, session=f"s{i % 7}@acme.test", role=ROLES[i % len(ROLES)], tenant_id="T1",
                              method=method, path=template.replace("{thing_id}", f"TH-{i}"),
                              template=template, query={}, body={"note": "x"} if method != "GET" else None,
                              status=200, resp={"id": f"TH-{i}", "status": "ok"}, has_auth=True))
    amap = ApiMap()
    add_to_map(amap, all_steps)
    ev = Evidence(amap, steps=all_steps)
    policy = load_policy()
    return _time(lambda: build_graph(ev, policy), repeat)


# -- gateway idempotency keys ------------------------------------------------------------------------
def bench_gateway_keys(repeat: int, used: int = 20_000) -> dict[str, float]:
    from preflight.safety import gateway as gw

    g = gw.Gateway.__new__(gw.Gateway)  # only the key table is exercised; nothing is sent
    g._keys, g._keys_lock = {}, __import__("threading").Lock()
    ctx = {"method": "POST"}
    for i in range(used):  # earlier requests: each left a used key with its response
        with g._own_key(f"key-{i:08d}", "fp", ctx) as attempt:
            attempt.response = object()
    counter = iter(range(used, used + repeat + 10))

    def once() -> None:
        with g._own_key(f"key-{next(counter):08d}", "fp", ctx) as attempt:
            attempt.response = object()
    return _time(once, repeat)


BENCHMARKS = {"redaction": bench_redaction, "graph_merge": bench_graph_merge, "graph_build": bench_graph_build,
              "gateway_keys": bench_gateway_keys}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repeat", type=int, default=30)
    ap.add_argument("--only", choices=sorted(BENCHMARKS), action="append")
    ap.add_argument("--json", type=Path, help="also write the results here")
    args = ap.parse_args(argv)
    results = {}
    for name in args.only or BENCHMARKS:
        results[name] = BENCHMARKS[name](args.repeat)
        r = results[name]
        print(f"{name:<14} median {r['median_ms']:>9.3f} ms   p95 {r['p95_ms']:>9.3f} ms   "
              f"(min {r['min_ms']}, max {r['max_ms']}, n {r['n']})", flush=True)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
