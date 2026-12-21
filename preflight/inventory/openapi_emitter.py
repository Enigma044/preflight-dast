"""Emit an OpenAPI 3 document inferred by Preflight from the map and the inventory.

It is marked as inferred (``info.x-preflight.inferred``) and is never mixed with an OpenAPI document given
as input: that one only feeds the "documented" fact. Each operation carries its parameters, request body,
response field names and JSON types seen in recorded traffic, its authentication (``security: []`` when an
anonymous GET was answered), and ``x-preflight`` with the label, reason, recommendation, owner and sources.
Harness routes and front-end assets (``exclude_paths`` in inventory.yaml) stay out.
"""

from __future__ import annotations

from typing import Any

from preflight.recon.api_map import ApiMap, path_params

from .classifier import Label
from .policy import load_inventory_policy

_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


def _type(value: Any) -> str:
    return {bool: "boolean", int: "integer", float: "number", str: "string"}.get(type(value), "string")


def emit_openapi(amap: ApiMap, labels: list[Label], title: str = "Inferred API",
                 rows: list[dict[str, Any]] | None = None, documented_input: str | None = None,
                 nodes: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """``rows``: the inventory report's endpoints (label, recommendation, owner ...); without them the
    labels alone are used. ``nodes``: graph endpoint attributes (login requirement, response fields)."""
    policy = load_inventory_policy()
    by_key = {lab.endpoint: lab for lab in labels}
    report = {r["endpoint"]: r for r in rows or ()}
    nodes = nodes or {}
    keys = sorted(set(amap.endpoints) | set(report) | set(by_key))
    paths: dict[str, dict[str, Any]] = {}
    for key in keys:
        method, path = key.split(" ", 1)
        if method not in _METHODS or policy.excluded(path):
            continue
        ep, row, node, lab = amap.endpoints.get(key), report.get(key, {}), nodes.get(key, {}), by_key.get(key)
        params = [{"name": p, "in": "path", "required": True, "schema": {"type": "string"}}
                  for p in path_params(path)]
        params += [{"name": q, "in": "query", "schema": {"type": "string"}}
                   for q in (ep.query_params if ep else ())]
        op: dict[str, Any] = {"parameters": params, "responses": _responses(ep, node),
                              "x-preflight": _meta(ep, row, lab)}
        anon = row.get("anonymous", {})
        if anon.get("reachable"):
            op["security"] = []  # an anonymous GET was answered: no authentication in practice
        elif node.get("needs_auth") or (ep and ep.auth_seen):
            op["security"] = [{"bearerAuth": []}]
        if ep and ep.body_fields:
            op["requestBody"] = {"content": {"application/json": {"schema": {
                "type": "object",
                "properties": {k: {"type": _type(v)} for k, v in ep.body_fields.items()}}}}}
        paths.setdefault(path, {})[method.lower()] = op
    return {"openapi": "3.0.3",
            "info": {"title": title, "version": "inferred",
                     "description": "Inferred by Preflight from recorded traffic, front-end bundles, access "
                                    "logs and route manifests of a synthetic target. Not a supplied "
                                    "specification.",
                     "x-preflight": {"inferred": True, "generator": "Preflight",
                                     "documented_input": documented_input}},
            "paths": paths,
            "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}}


def _responses(ep: Any, node: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for status in sorted(ep.statuses) if ep and ep.statuses else [200]:
        resp: dict[str, Any] = {"description": f"HTTP {status} seen in traffic" if ep and ep.statuses
                                else "not seen in traffic"}
        types = ep.response_types.get(status, {}) if ep else {}
        names = set(types) | (set(node.get("response_fields") or ()) if 200 <= status < 300 else set())
        if names and 200 <= status < 300:
            resp["content"] = {"application/json": {"schema": {"type": "object", "properties": {
                n: _schema(types.get(n)) for n in sorted(names)}}}}
        out[str(status)] = resp
    return out


def _schema(json_type: str | None) -> dict[str, Any]:
    if json_type is None:
        return {}
    return {"type": "array", "items": {}} if json_type == "array" else {"type": json_type}


def _meta(ep: Any, row: dict[str, Any], lab: Label | None) -> dict[str, Any]:
    meta: dict[str, Any] = {"label": row.get("label") or (lab.label if lab else "unknown"),
                            "reason": row.get("reason") or (lab.reason if lab else ""),
                            "sources": sorted(ep.sources) if ep else []}
    if row:
        facts = row.get("facts", {})
        meta.update(documented=facts.get("documented"), deployed=facts.get("deployed"),
                    last_real_traffic=row.get("last_real_traffic"), owner=row.get("owner"),
                    recommendation=row.get("recommendation"), current_version=row.get("current_version"),
                    found_by=row.get("found_by"))
    return meta
