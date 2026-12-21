"""The application knowledge graph: typed nodes and edges, persisted and merged across deployments.

Node ids are ``<kind>:<name>``, for example ``endpoint:POST /api/v1/holds`` or ``role:admin``. The graph
holds names, shapes and statuses. It never holds credentials, tokens, emails or body values.

``merge`` folds the graph built for a new deployment into the stored one:

* an endpoint keeps the version it was first seen in, and gets the current one as last seen;
* an endpoint that disappears stays in the graph with ``present: false`` and ``removed_in``, as a
  summary only (``REMOVED_KEEP``): its old attributes describe nothing that exists any more. If it comes
  back, ``history`` keeps each removal and return;
* active evidence (role crawl, introspection) from an earlier deploy is carried forward for an
  endpoint whose shape did not change, and says which deploy it came from;
* the deployment list records what was added, removed or changed. Re-running the same version
  replaces its entry, so a rerun is idempotent. Only the last two entries keep their endpoint
  ``shapes``: the next diff needs the last one, and the re-merge of the same version (the active
  pass after the passive one) diffs against the one before it. Older shapes are never read again.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from preflight.safety.files import read_file, replace_file

SCHEMA = 1
NODE_KINDS = frozenset({"endpoint", "parameter", "role", "tenant", "persona", "auth", "workflow", "step",
                        "invariant", "deployment", "service", "dns", "certificate"})
EDGE_KINDS = frozenset({
    "has_param", "requires", "can_call", "denied", "member_of", "has_role", "uses", "has_step",
    "maps_to", "next", "applies_to", "introduced_in", "served_by", "points_to", "covers",
})
# Attributes that come from active discovery and may be carried to a later deploy.
ACTIVE_ATTRS = ("allowed_methods", "needs_auth", "auth_basis", "anonymous_access", "anonymous_status",
                "exists")
ACTIVE_EDGES = frozenset({"can_call", "denied"})
# What a removed endpoint keeps, so the file does not grow with every endpoint that ever existed.
REMOVED_KEEP = ("kind", "name", "method", "path", "first_seen", "last_seen", "present", "removed_in",
                "history")
HISTORY_KEEP = 20  # removals and returns kept per endpoint


class GraphError(ValueError):
    """A node or edge of an unknown kind, or an edge to a node that does not exist."""


EdgeKey = tuple[str, str, str]  # (source node, edge kind, destination node)


class Edges(dict[EdgeKey, dict[str, Any]]):
    """The edge map, indexed by source and by destination node, so ``out`` and ``into`` read only the
    edges of one node instead of every edge in the graph (which made a merge quadratic). Every way of
    changing the map keeps the indexes in step; ``copy`` gives a plain dict."""

    def __init__(self, items: Any = (), /) -> None:
        super().__init__()
        self.by_src: dict[str, set[EdgeKey]] = {}
        self.by_dst: dict[str, set[EdgeKey]] = {}
        self.update(items)

    def _add(self, key: EdgeKey) -> None:
        self.by_src.setdefault(key[0], set()).add(key)
        self.by_dst.setdefault(key[2], set()).add(key)

    def _drop(self, key: EdgeKey) -> None:
        for index, node in ((self.by_src, key[0]), (self.by_dst, key[2])):
            keys = index.get(node)
            if keys is not None:
                keys.discard(key)
                if not keys:
                    del index[node]

    def __setitem__(self, key: EdgeKey, value: dict[str, Any]) -> None:
        if key not in self:
            self._add(key)
        super().__setitem__(key, value)

    def __delitem__(self, key: EdgeKey) -> None:
        super().__delitem__(key)
        self._drop(key)

    def setdefault(self, key: EdgeKey, default: Any = None) -> Any:
        if key not in self:
            self[key] = default
        return super().__getitem__(key)

    def pop(self, key: EdgeKey, *default: Any) -> Any:
        if key in self:
            self._drop(key)
        return super().pop(key, *default)

    def popitem(self) -> tuple[EdgeKey, dict[str, Any]]:
        key, value = super().popitem()
        self._drop(key)
        return key, value

    def clear(self) -> None:
        super().clear()
        self.by_src.clear()
        self.by_dst.clear()

    def update(self, items: Any = (), /, **kw: Any) -> None:
        for key, value in dict(items, **kw).items():
            self[key] = value

    def __ior__(self, items: Any) -> Edges:
        self.update(items)
        return self

    def copy(self) -> dict[EdgeKey, dict[str, Any]]:
        return dict(self)

    def of(self, node: str, *, into: bool = False) -> set[EdgeKey]:
        """Keys of the edges leaving ``node`` (or, with ``into``, arriving at it)."""
        return (self.by_dst if into else self.by_src).get(node, set())


@dataclass
class KnowledgeGraph:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: Edges = field(default_factory=Edges)
    deployments: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "edges" and not isinstance(value, Edges):
            value = Edges(value)  # any mapping given or assigned is indexed
        object.__setattr__(self, name, value)

    # -- building ----------------------------------------------------------------------------
    def node(self, kind: str, name: str, /, **attrs: Any) -> str:
        if kind not in NODE_KINDS:
            raise GraphError(f"unknown node kind {kind!r}")
        nid = f"{kind}:{name}"
        self.nodes.setdefault(nid, {"kind": kind, "name": name}).update(attrs)
        return nid

    def edge(self, src: str, kind: str, dst: str, /, **attrs: Any) -> None:
        if kind not in EDGE_KINDS:
            raise GraphError(f"unknown edge kind {kind!r}")
        if src not in self.nodes or dst not in self.nodes:
            raise GraphError(f"edge {kind} between unknown nodes {src!r} -> {dst!r}")
        current = self.edges.setdefault((src, kind, dst), {})
        for k, v in attrs.items():
            if isinstance(v, list) and isinstance(current.get(k), list):
                current[k] = sorted(set(current[k]) | set(v))
            else:
                current[k] = v

    # -- reading -----------------------------------------------------------------------------
    def of_kind(self, kind: str) -> dict[str, dict[str, Any]]:
        return {k: v for k, v in self.nodes.items() if v["kind"] == kind}

    def out(self, src: str, kind: str | None = None) -> list[tuple[str, dict[str, Any]]]:
        """(destination, attributes) of the edges leaving ``src``, by destination (then edge kind)."""
        keys = sorted((d, k, s) for s, k, d in self.edges.of(src) if kind in (None, k))
        return [(d, self.edges[(s, k, d)]) for d, k, s in keys]

    def into(self, dst: str, kind: str | None = None) -> list[tuple[str, dict[str, Any]]]:
        """(source, attributes) of the edges arriving at ``dst``, by source (then edge kind)."""
        keys = sorted((s, k, d) for s, k, d in self.edges.of(dst, into=True) if kind in (None, k))
        return [(s, self.edges[(s, k, d)]) for s, k, d in keys]

    def summary(self) -> dict[str, Any]:
        kinds: dict[str, int] = {}
        for n in self.nodes.values():
            kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
        return {"nodes": len(self.nodes), "edges": len(self.edges), "by_kind": dict(sorted(kinds.items())),
                "workflows": {n["name"]: {"complete": n.get("complete"), "observed": n.get("observed")}
                              for n in self.of_kind("workflow").values()},
                "deployments": [d["version"] for d in self.deployments],
                "last_diff": {k: self.deployments[-1][k] for k in ("added", "removed", "changed")}
                if self.deployments else None}

    # -- persistence ---------------------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {"schema": SCHEMA, "deployments": self.deployments, "notes": self.notes,
                "nodes": dict(sorted(self.nodes.items())),
                "edges": [{"src": s, "kind": k, "dst": d, **a}
                          for (s, k, d), a in sorted(self.edges.items())]}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KnowledgeGraph:
        g, dropped = cls._read(data)
        if dropped:
            raise GraphError(f"bad {dropped[0][0]} {dropped[0][1]}")
        return g

    @classmethod
    def _read(cls, data: Any) -> tuple[KnowledgeGraph, list[tuple[str, str]]]:
        """The valid part of a stored graph, and the (kind, id) of each item left out. Raises GraphError
        when ``data`` is not a graph at all."""
        if not isinstance(data, dict) or data.get("schema") != SCHEMA:
            found = data.get("schema") if isinstance(data, dict) else None
            raise GraphError(f"unsupported graph schema {found!r}")
        nodes, edges, deps, notes = (data.get(k) for k in ("nodes", "edges", "deployments", "notes"))
        if not (isinstance(nodes, dict) and isinstance(edges, list) and isinstance(deps, list)
                and isinstance(notes, list | None)):
            raise GraphError("graph sections have the wrong type")
        g = cls(notes=[n for n in notes or () if isinstance(n, str)])
        dropped: list[tuple[str, str]] = []
        for d in deps:
            if _valid_deployment(d):
                g.deployments.append(d)
            else:
                dropped.append(("deployment", repr(d)))
        for nid, attrs in nodes.items():
            if _valid_node(nid, attrs):
                g.nodes[nid] = dict(attrs)
            else:
                dropped.append(("node", str(nid)))
        for raw in edges:
            try:
                e = dict(raw)
                src, kind, dst = e.pop("src"), e.pop("kind"), e.pop("dst")
                g.edge(src, kind, dst, **e)
            except (GraphError, KeyError, TypeError, ValueError):
                dropped.append(("edge", " ".join(str(raw.get(k)) for k in ("src", "kind", "dst"))
                                if isinstance(raw, dict) else repr(raw)))
        return g, dropped

    def save(self, path: Path | str) -> None:
        replace_file(Path(path), json.dumps(self.to_dict(), indent=1, sort_keys=True) + "\n")

    @classmethod
    def load(cls, path: Path | str) -> KnowledgeGraph | None:
        """The stored graph, or None when there is none. A damaged file never stops the run: the valid
        part is loaded, a note says what was dropped, and the file as it was is kept as ``<name>.bak``
        (the next save replaces it). A file that is not a graph at all starts a fresh history."""
        p = Path(path)
        if not p.exists():
            return None
        bak = p.with_name(p.name + ".bak")
        try:
            g, dropped = cls._read(json.loads(read_file(p)))
        except (OSError, ValueError) as exc:  # GraphError and bad UTF-8 are ValueErrors
            fresh = cls()
            fresh.notes.append(f"stored graph unreadable, history restarted: {type(exc).__name__}"
                               f"{_keep_original(p, bak)}")
            return fresh
        if dropped:
            g.notes.append(f"stored graph damaged, kept the valid part: dropped {_describe(dropped)}"
                           f"{_keep_original(p, bak)}")
        return g


def _valid_deployment(d: Any) -> bool:
    return (isinstance(d, dict) and isinstance(d.get("version"), str)
            and isinstance(d.get("shapes", {}), dict))


def _valid_node(nid: Any, attrs: Any) -> bool:
    if not (isinstance(attrs, dict) and attrs.get("kind") in NODE_KINDS and isinstance(attrs.get("name"), str)
            and nid == f"{attrs['kind']}:{attrs['name']}"):
        return False
    # merge sorts the old graph's parameters by these, so they must be strings
    return attrs["kind"] != "parameter" or all(isinstance(attrs.get(k), str)
                                               for k in ("location", "param", "type"))


def _describe(dropped: list[tuple[str, str]]) -> str:
    """For example ``1 node (role:x), 2 edges (a, b)``. At most three ids per kind, each cut short."""
    parts = []
    for kind in ("deployment", "node", "edge"):
        ids = [i for k, i in dropped if k == kind]
        if ids:
            shown = ", ".join(i[:100] for i in ids[:3]) + (", ..." if len(ids) > 3 else "")
            parts.append(f"{len(ids)} {kind}{'s' if len(ids) > 1 else ''} ({shown})")
    return ", ".join(parts)


def _keep_original(p: Path, bak: Path) -> str:
    try:
        shutil.copyfile(p, bak)
    except OSError as exc:
        return f"; could not keep the original ({type(exc).__name__})"
    return f"; original kept as {bak.name}"


# ------------------------------------------------------------------------------------ merging
def _params(g: KnowledgeGraph, nid: str) -> tuple:
    return tuple(sorted((a["location"], a["param"], a["type"]) for d, _ in g.out(nid, "has_param")
                        if (a := g.nodes[d])))


def shape_hash(g: KnowledgeGraph, nid: str) -> str:
    """What a deploy can change about an endpoint: its parameters and methods. The login requirement is
    compared on its own (``_auth_changed``), because how it was learned can differ between deploys."""
    n = g.nodes[nid]
    raw = json.dumps([_params(g, nid), sorted(n.get("allowed_methods") or ())])
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def _auth_changed(old: list | None, new: list | None) -> bool:
    """A login requirement changed only when both deploys learned it the same way: the HAR says "needs a
    login" whenever the client sent a token, a probe says what the server enforces, so the two can
    disagree on an endpoint that did not change."""
    return bool(old and new and None not in (old[0], new[0]) and old[1] == new[1] and old[0] != new[0])


def merge(previous: KnowledgeGraph | None, current: KnowledgeGraph, version: str, bundle: str = "",
          detected_at: str = "", active: bool = True, trigger: str = "") -> KnowledgeGraph:
    """Fold ``current`` (built for ``version``) into ``previous``. Returns the merged graph. With a
    ``trigger`` (a change seen without a new version, such as a new route in the access log) the merge is
    a new entry diffed against the last accepted inventory, not a redo of the last entry."""
    prev = previous or KnowledgeGraph()
    same_version = bool(prev.deployments) and prev.deployments[-1]["version"] == version and not trigger
    history = prev.deployments[:-1] if same_version else list(prev.deployments)
    base = history[-1] if history else None
    merged = KnowledgeGraph(nodes={k: dict(v) for k, v in current.nodes.items()},
                            edges={k: dict(v) for k, v in current.edges.items()},
                            notes=list(prev.notes))  # history notes only; build notes go on the deploy
    now = {k for k, v in current.of_kind("endpoint").items() if v.get("present", True)}

    for nid in sorted(now):
        old = prev.nodes.get(nid, {})
        node = merged.nodes[nid]
        node.update(first_seen=old.get("first_seen", version), last_seen=version, present=True)
        node.pop("removed_in", None)
        gone = list(old.get("history", []))
        if old.get("removed_in"):  # it came back: keep when it was gone, not only when it was first seen
            gone.append({"removed_in": old["removed_in"], "returned_in": version})
        if gone:
            node["history"] = gone[-HISTORY_KEEP:]
        if not active and old and _params(prev, nid) == _params(current, nid):
            _carry_active(prev, merged, nid)
    for nid in set(prev.of_kind("endpoint")) - now:
        node = dict(prev.nodes[nid])
        if node.get("present", True):
            node.update(present=False, removed_in=version)
        merged.nodes[nid] = {k: node[k] for k in REMOVED_KEEP if k in node}
    if not active:
        _carry_personas(prev, merged)

    shapes = {nid: shape_hash(merged, nid) for nid in sorted(now)}
    old_shapes = base.get("shapes", {}) if base else {}
    auths = {nid: [merged.nodes[nid].get("needs_auth"), merged.nodes[nid].get("auth_basis")]
             for nid in sorted(now)}
    old_auths = base.get("auths", {}) if base else {}
    seen = {d["version"] for d in history}
    # an older version deployed again: a real deploy, but not a new version
    rollback = version in seen and not (history and history[-1]["version"] == version)
    for d in history:  # one node per version: a rollback does not overwrite where the version came from
        if ("deployment:" + d["version"]) not in merged.nodes:
            merged.node("deployment", d["version"], bundle=d.get("bundle", ""),
                        detected_at=d.get("detected_at", ""), previous=d.get("previous"))
    if not rollback and ("deployment:" + version) not in merged.nodes:
        merged.node("deployment", version, bundle=bundle, detected_at=detected_at,
                    previous=base["version"] if base else None)
    for nid, node in merged.of_kind("endpoint").items():
        first = merged.node("deployment", node["first_seen"]) if node.get("first_seen") else None
        if first:
            merged.edge(nid, "introduced_in", first)
    older = [{k: v for k, v in d.items() if k not in ("shapes", "auths")} for d in history[:-1]]
    merged.deployments = older + history[-1:] + [{
        "version": version, "bundle": bundle, "detected_at": detected_at,
        "previous": base["version"] if base else None,
        "added": sorted(set(shapes) - set(old_shapes)), "removed": sorted(set(old_shapes) - set(shapes)),
        "changed": sorted(k for k in set(shapes) & set(old_shapes)
                          if shapes[k] != old_shapes[k] or _auth_changed(old_auths.get(k), auths[k])),
        "rollback": rollback,
        "trigger": trigger or (prev.deployments[-1].get("trigger", "") if same_version else ""),
        "active_discovery": active, "notes": list(dict.fromkeys(current.notes)),
        "shapes": shapes, "auths": auths}]
    return merged


def _carry_active(prev: KnowledgeGraph, merged: KnowledgeGraph, nid: str) -> None:
    old, node = prev.nodes[nid], merged.nodes[nid]
    carried = False
    for attr in ACTIVE_ATTRS:
        if old.get(attr) is not None and node.get(attr) is None:
            node[attr] = old[attr]
            carried = True
    for s, k, d in sorted(prev.edges.of(nid, into=True)):
        if k in ACTIVE_EDGES and s in prev.nodes and (s, k, d) not in merged.edges:
            a = prev.edges[(s, k, d)]
            merged.nodes.setdefault(s, dict(prev.nodes[s]))
            merged.edges[(s, k, d)] = {**a, "observed_in": a.get("observed_in") or old.get("last_seen")}
            carried = True
    if carried:
        node["active_evidence_from"] = old.get("active_evidence_from") or old.get("last_seen")
        for key in [k for k in merged.edges.of(nid) if k[1] == "requires"]:
            del merged.edges[key]  # point the login requirement at what was carried
        auth = merged.node("auth", {True: "session", False: "none", None: "unknown"}[node.get("needs_auth")])
        merged.edge(nid, "requires", auth, basis=node.get("auth_basis"))
        node["roles_allowed"] = sorted(merged.nodes[r]["name"] for r, _ in merged.into(nid, "can_call"))
        node["roles_denied"] = sorted(merged.nodes[r]["name"] for r, _ in merged.into(nid, "denied"))


def _carry_personas(prev: KnowledgeGraph, merged: KnowledgeGraph) -> None:
    for (s, k, d), a in prev.edges.items():
        if k in ("member_of", "has_role") and s in prev.nodes and d in prev.nodes:
            merged.nodes.setdefault(s, dict(prev.nodes[s]))
            merged.nodes.setdefault(d, dict(prev.nodes[d]))
            merged.edges.setdefault((s, k, d), dict(a))
