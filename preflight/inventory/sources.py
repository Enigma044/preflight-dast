"""Offline inputs for the API inventory, each a fixture file the deploy pipeline or a person supplies:

==========================  ==========================================================================
log export declaration      the window, sampling and paths the access-log export covers
documented spec (optional)  an OpenAPI document given as input: the "documented" source
gateway route config        the routes a gateway or load balancer sends to a service, and since when
DNS / certificate history   host names seen over time (DNS records, certificate transparency)
public archive captures     Wayback-style capture list; offline only, see below
==========================  ==========================================================================

Every file must say ``synthetic: true`` (``x-synthetic: true`` in an OpenAPI document): nothing here is
real TBO telemetry, and a file that does not say so is refused. Files are size-capped and each entry is
checked; their text is data, never an instruction. Host names must sit under reserved test domains and
addresses must be private or loopback (``knowledge.inventory``), so a fixture cannot point at a real system.

Public archives are offline on purpose: the single-egress rule allows requests only to the approved target
through the gateway, and the Wayback Machine is on the internet. A capture list exported by a person (for
example the CDX API's JSON) is read as a file instead. Nothing in this module opens a connection.
"""

from __future__ import annotations

import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from preflight.knowledge.inventory import synthetic_address, synthetic_name
from preflight.recon.router_dump import normalize_route
from preflight.safety.files import read_file

MAX_BYTES = 1_000_000
MAX_ITEMS = 2000
# scheme://host[:port][/path][?query]; parsed here because urllib is off limits outside the gateway
_URL = re.compile(r"^https?://(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?(?P<path>/[^?#]*)?(?:[?#].*)?$")
_METHODS = ("get", "post", "put", "patch", "delete")
_PATH = re.compile(r"^/[A-Za-z0-9._~\-/{}:]*$")


def url_host(url: str) -> str:
    """The lower-case host name of an http(s) URL, or "" when it is not one."""
    m = _URL.match(url)
    return m["host"].strip("[]").lower() if m else ""


class SourceError(ValueError):
    """An inventory fixture is unreadable, too large, not marked synthetic or has a bad entry."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _route_path(v: str) -> str:
    if not (_PATH.match(v) and len(v) <= 300):
        raise ValueError(f"bad path {v!r}")
    return v


def _load(path: Path | str) -> Any:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_BYTES:
            raise SourceError(f"{p.name} is larger than {MAX_BYTES} bytes")
        text = read_file(p)
        data = json.loads(text) if p.suffix == ".json" else yaml.safe_load(text)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        if isinstance(exc, SourceError):
            raise
        raise SourceError(f"cannot read {p.name}: {exc}") from exc
    if not isinstance(data, dict) or not (data.get("synthetic") is True or data.get("x-synthetic") is True):
        raise SourceError(f"{p.name} does not say it is synthetic (synthetic: true); refused")
    return data


def _model(model: type[BaseModel], path: Path | str) -> Any:
    try:
        return model.model_validate(_load(path))
    except ValidationError as exc:
        raise SourceError(f"{Path(path).name} is invalid: {exc.errors()[0]['msg']} at "
                          f"{'.'.join(map(str, exc.errors()[0]['loc']))}") from None


# -- the access-log export declaration ------------------------------------------------------------
class LogExport(_Strict):
    synthetic: bool
    note: str = ""
    start: date = Field(alias="from")
    end: date = Field(alias="to")
    sampling_rate: float = Field(gt=0, le=1)
    covers: tuple[str, ...] = Field(min_length=1, max_length=50)

    @field_validator("covers")
    @classmethod
    def _covers(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_route_path(p) for p in v)

    def covered(self, path: str) -> bool:
        return any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") or p == "/"
                   for p in self.covers)


def load_log_export(path: Path | str) -> LogExport:
    export = _model(LogExport, path)
    if export.end < export.start:
        raise SourceError("log export ends before it starts")
    return export


# -- a documented spec given as input -----------------------------------------------------------------
def load_documented_spec(path: Path | str) -> set[str]:
    """``"METHOD /template"`` for every operation of a supplied OpenAPI document. Only the operation list is
    read; the document is kept apart from the OpenAPI Preflight infers and is never merged into it."""
    data = _load(path)
    if not str(data.get("openapi", "")).startswith("3.") or not isinstance(data.get("paths"), dict):
        raise SourceError(f"{Path(path).name} is not an OpenAPI 3 document with paths")
    if len(data["paths"]) > MAX_ITEMS:
        raise SourceError(f"{Path(path).name} has more than {MAX_ITEMS} paths")
    out: set[str] = set()
    for p, ops in data["paths"].items():
        if not (isinstance(p, str) and _PATH.match(p) and isinstance(ops, dict)):
            raise SourceError(f"bad path {p!r} in {Path(path).name}")
        out |= {f"{m.upper()} {normalize_route(p)}" for m in ops if m in _METHODS}
    return out


# -- the gateway / load-balancer route config ----------------------------------------------------------
class GatewayRoute(_Strict):
    path: str  # ends with "/" for a prefix route; ``:param`` and ``{param}`` both allowed
    methods: tuple[str, ...] = ()
    upstream: str = Field(pattern=r"^[a-z][a-z0-9-]{0,40}$")
    since: date

    @field_validator("path")
    @classmethod
    def _path(cls, v: str) -> str:
        return _route_path(v)

    @field_validator("methods")
    @classmethod
    def _methods(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if bad := [m for m in v if m.lower() not in _METHODS]:
            raise ValueError(f"unknown methods {bad}")
        return tuple(m.upper() for m in v)

    @property
    def prefix(self) -> bool:
        return self.path.endswith("/")

    @property
    def template(self) -> str:
        return normalize_route(self.path.rstrip("/") or "/")

    def keys(self) -> list[str]:
        return [] if self.prefix else [f"{m} {self.template}" for m in self.methods]

    def routes(self, path: str) -> bool:
        return self.prefix and path.startswith(self.path) or not self.prefix and path == self.template


class GatewayConfig(_Strict):
    synthetic: bool
    note: str = ""
    routes: tuple[GatewayRoute, ...] = Field(max_length=MAX_ITEMS)


def load_gateway_routes(path: Path | str) -> GatewayConfig:
    cfg = _model(GatewayConfig, path)
    if bad := [r.path for r in cfg.routes if not r.prefix and not r.methods]:
        raise SourceError(f"gateway route {bad[0]} names no methods")
    return cfg


# -- DNS and certificate history ---------------------------------------------------------------------
class SeenHost(_Strict):
    name: str
    address: str

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return synthetic_name(v)

    @field_validator("address")
    @classmethod
    def _address(cls, v: str) -> str:
        return synthetic_address(v)


class Snapshot(_Strict):
    taken: date
    source: str = Field(pattern=r"^(dns|ct)$")
    hosts: tuple[SeenHost, ...] = Field(max_length=MAX_ITEMS)


class HostHistory(_Strict):
    synthetic: bool
    note: str = ""
    snapshots: tuple[Snapshot, ...] = Field(min_length=1, max_length=200)


def load_host_history(path: Path | str) -> HostHistory:
    return _model(HostHistory, path)


def host_timeline(history: HostHistory) -> dict[str, dict[str, Any]]:
    """Each host's address, first and last snapshot, sources, and whether the newest snapshot of its
    source still has it: the diff across deploys."""
    latest = {}
    for snap in history.snapshots:
        latest[snap.source] = max(latest.get(snap.source, snap.taken), snap.taken)
    out: dict[str, dict[str, Any]] = {}
    for snap in sorted(history.snapshots, key=lambda s: s.taken):
        for h in snap.hosts:
            row = out.setdefault(h.name, {"address": h.address, "first_seen": snap.taken.isoformat(),
                                          "sources": set(), "current": False})
            row["address"], row["last_seen"] = h.address, snap.taken.isoformat()
            row["sources"].add(snap.source)
            row["current"] |= snap.taken == latest[snap.source]
    return {k: {**v, "sources": sorted(v["sources"])} for k, v in sorted(out.items())}


# -- public archive captures (offline) ----------------------------------------------------------------
class Capture(_Strict):
    timestamp: str = Field(pattern=r"^\d{14}$")
    url: str = Field(max_length=500)
    status: int = Field(ge=100, le=599)
    mimetype: str = Field(max_length=80)

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        if not (m := _URL.match(v)):
            raise ValueError(f"bad capture url {v!r}")
        synthetic_name(m["host"])
        _route_path(m["path"] or "/")
        return v

    @property
    def host(self) -> str:
        return url_host(self.url)

    @property
    def path(self) -> str:
        m = _URL.match(self.url)
        return (m["path"] if m else "") or "/"

    @property
    def when(self) -> str:
        return datetime.strptime(self.timestamp, "%Y%m%d%H%M%S").date().isoformat()


class Archive(_Strict):
    synthetic: bool
    note: str = ""
    captures: tuple[Capture, ...] = Field(max_length=MAX_ITEMS)


def load_archive(path: Path | str) -> Archive:
    return _model(Archive, path)
