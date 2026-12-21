"""Runtime route introspection: ask the running target which methods a path takes, and which reads
need a login, without calling anything that changes state.

* A request to a random path that cannot exist shows what "not found" looks like on this target.
* ``OPTIONS`` on a known path: a ``405`` (or ``200``/``204``) with an ``Allow`` header lists the
  methods the router has for it, including ones no client was seen using. The methods themselves
  are never sent.
* A ``GET`` with no credentials, using only ids already seen in traffic, shows whether a read needs
  a login (``401``/``403``) or answers anyone (``2xx``). Only field names are kept from the answer.

Every request goes through the gateway, is budgeted, and skips the paths the agent may never touch.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from preflight.execution.client import ApiClient, DeployPending, Inconclusive
from preflight.safety import ceiling

from .api_map import path_params
from .har_parser import top_level_fields

_KNOWN = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")


@dataclass(frozen=True)
class Probe:
    kind: str  # baseline | allow | anonymous
    method: str
    template: str
    status: int
    allow: tuple[str, ...] = ()
    fields: tuple[str, ...] = ()


@dataclass
class IntrospectionReport:
    probes: list[Probe] = field(default_factory=list)
    not_found_status: int | None = None
    notes: list[str] = field(default_factory=list)
    requests: int = 0
    refused: list[tuple[str, str]] = field(default_factory=list)  # (kind, template) the gateway refused

    def _first(self, kind: str, template: str) -> Probe | None:
        return next((p for p in self.probes if p.kind == kind and p.template == template), None)

    def allowed_methods(self, template: str) -> tuple[str, ...] | None:
        p = self._first("allow", template)
        return p.allow if p and p.allow else None

    def exists(self, template: str) -> bool | None:
        p = self._first("allow", template)
        if p is None or self.not_found_status is None:
            return None
        return bool(p.allow) or p.status != self.not_found_status

    def anonymous(self, template: str) -> Probe | None:
        return self._first("anonymous", template)


def _forbidden(path: str) -> bool:
    return any(p.search(path) for p in ceiling.FORBIDDEN_TARGET_PATHS)


def _concrete(template: str, examples: dict[str, list[str]], placeholder: str | None) -> str | None:
    path = template
    for param in path_params(template):
        values = sorted(examples.get(param, ()))
        value = values[0] if values else placeholder
        if value is None:
            return None
        path = path.replace("{" + param + "}", value, 1)
    return path


def _allow(header: str) -> tuple[str, ...]:
    return tuple(sorted({m.strip().upper() for m in header.split(",") if m.strip().upper() in _KNOWN}))


def introspect(client: ApiClient, templates: dict[str, dict[str, list[str]]], get_templates: set[str],
               max_requests: int, methods: tuple[str, ...] = ("OPTIONS",),
               anonymous_get: bool = True, resume: IntrospectionReport | None = None) -> IntrospectionReport:
    """``templates``: path template -> example ids per parameter; ``get_templates``: those with a GET.

    With ``resume`` (the report of a run a deploy interrupted), what it already asked is kept, the budget
    counts what it spent, and only the rest is asked. When the client raises DeployPending, the report so
    far rides on the exception as ``partial``."""
    report = resume or IntrospectionReport()
    asked = {(p.kind, p.template) for p in report.probes} | set(report.refused)
    try:
        _introspect(client, report, asked, templates, get_templates, max_requests, methods, anonymous_get)
    except DeployPending as stop:
        stop.partial = report
        raise
    return report


def _introspect(client: ApiClient, report: IntrospectionReport, asked: set[tuple[str, str]],
                templates: dict[str, dict[str, list[str]]], get_templates: set[str], max_requests: int,
                methods: tuple[str, ...], anonymous_get: bool) -> None:
    def send(kind: str, method: str, template: str, path: str) -> Probe | None:
        if (kind, template) in asked:
            return report._first(kind, template)
        if report.requests >= max_requests:
            return None
        try:
            ex = client.call(method, path, label=f"introspect: {method} {template}", actor="introspection",
                             purpose="discovery")
        except Inconclusive as exc:
            report.requests += 1
            report.refused.append((kind, template))
            report.notes.append(f"{method} {template} refused ({exc})")
            return None
        report.requests += 1
        body = ex.json() if ex.ok and kind == "anonymous" else None
        probe = Probe(kind, method, template, ex.status, _allow(ex.headers.get("allow", "")),
                      tuple(sorted(top_level_fields(body))) if body is not None else ())
        report.probes.append(probe)
        return probe

    if max_requests <= 0:
        report.notes.append("introspection budget is zero; nothing sent")
        return
    method = methods[0] if methods else "OPTIONS"
    if not any(k == "baseline" for k, _ in asked):
        nowhere = f"/preflight-probe-{secrets.token_hex(8)}-not-a-route"
        base = send("baseline", method, nowhere, nowhere)
        report.not_found_status = base.status if base else None
    for template in sorted(templates):
        if _forbidden(template):
            continue
        path = _concrete(template, templates[template], placeholder="1")
        if path is None:
            continue
        if send("allow", method, template, path) is None and report.requests >= max_requests:
            break
    if anonymous_get:
        for template in sorted(get_templates):
            if _forbidden(template):
                continue
            path = _concrete(template, templates.get(template, {}), placeholder=None)
            if path is None:
                continue  # no id seen in traffic: an invented one would prove nothing
            if send("anonymous", "GET", template, path) is None and report.requests >= max_requests:
                break
    if report.requests >= max_requests:
        report.notes.append(f"introspection budget of {max_requests} requests spent")
