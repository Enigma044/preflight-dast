"""Read the router table a deployment publishes (a "router dump"), one file per deploy.

Frameworks can list their routes at start-up (Spring's mappings, ``rails routes``, a FastAPI route
list). The deploy pipeline saves that list next to the build. It is optional evidence: it says a
route is declared, not that anyone calls it or that it is documented. The file is untrusted input,
so it is size-capped and every entry is checked; text in it is never run or used as an instruction.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from preflight.safety.files import read_file

from .api_map import singular

MAX_ROUTES = 2000
MAX_BYTES = 2_000_000
_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
_PATH = re.compile(r"^/[A-Za-z0-9._~\-/{}:]*$")
_NAME = re.compile(r"^[A-Za-z0-9_.\-]{0,80}$")


class RouterDumpError(ValueError):
    """The router dump is unreadable, too large or has an entry that is not a route."""


@dataclass(frozen=True)
class DeclaredRoute:
    method: str
    template: str  # parameters renamed the way recon names them: /bookings/{booking_id}
    name: str

    @property
    def key(self) -> str:
        return f"{self.method} {self.template}"


def normalize_route(path: str) -> str:
    """``/bookings/{bid}/pay`` -> ``/bookings/{booking_id}/pay``, the same names ``templatize`` gives."""
    out: list[str] = []
    for seg in path.split("/"):
        if seg.startswith("{") and seg.endswith("}"):
            out.append("{" + (singular(out[-1]) if out and "{" not in out[-1] else "id") + "_id}")
        else:
            out.append(seg)
    return "/".join(out)


def load_router_dump(path: Path | str) -> tuple[str, list[DeclaredRoute]]:
    """Returns (the version the dump says it belongs to, its routes)."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_BYTES:
            raise RouterDumpError(f"{p.name} is larger than {MAX_BYTES} bytes")
        data = json.loads(read_file(p))
    except (OSError, ValueError) as exc:
        raise RouterDumpError(f"cannot read router dump {p.name}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("routes"), list):
        raise RouterDumpError("router dump must be an object with a 'routes' list")
    if len(data["routes"]) > MAX_ROUTES:
        raise RouterDumpError(f"router dump has more than {MAX_ROUTES} routes")
    routes: set[DeclaredRoute] = set()
    for r in data["routes"]:
        if not isinstance(r, dict):
            raise RouterDumpError("each route must be an object")
        method, rpath, name = r.get("method"), r.get("path"), r.get("name", "")
        if not (isinstance(method, str) and method.upper() in _METHODS):
            raise RouterDumpError(f"bad method {method!r}")
        if not (isinstance(rpath, str) and _PATH.match(rpath) and len(rpath) <= 300):
            raise RouterDumpError(f"bad path {rpath!r}")
        if not (isinstance(name, str) and _NAME.match(name)):
            raise RouterDumpError(f"bad route name {name!r}")
        if method.upper() in ("HEAD", "OPTIONS"):
            continue  # added by the framework for every GET route; says nothing new
        routes.add(DeclaredRoute(method.upper(), normalize_route(rpath), name))
    version = data.get("version")
    return (version if isinstance(version, str) else ""), sorted(routes, key=lambda x: x.key)
