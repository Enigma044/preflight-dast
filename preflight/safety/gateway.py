"""Safety gateway: the ONLY module in ``preflight/`` allowed to perform network I/O.

Every request an agent wants to make goes through ``Gateway.send``. In order, it:

1. checks the kill switch (memory flag + ``out/KILL``);
2. verifies the SHA-256 of every policy file; tampering trips the kill switch;
3. reduces the URL to one canonical form and checks it against ``scope.yaml`` *and* the hard ceiling in
   ``ceiling.py``. That form is what is checked, approved, logged and sent;
4. checks headers and the size of URL, headers and body;
5. answers from memory if this idempotency key was already used for the same request;
6. holds reserved actions (pay / cancel / refund / role change / supplier callbacks) until a
   human has approved that exact request, or a plan approval a human granted covers it (same plan, an
   approved rule + method + path template, an approved persona, budget left, not expired);
7. waits for a rate-limit token and any health backoff, then for a free slot, watching the kill switch;
8. re-checks the kill switch and policy files, pins the host to a checked IP address and spends the approval
   (or one unit of the plan approval's budget);
9. checks the kill switch a last time and sends (no redirects, no proxies, no shared cookies, capped size
   and time). Request and response go to the hash-chained audit log, secrets redacted.

Every refusal is audited too. ``tests/test_egress_guard.py`` fails the build if any other module
under ``preflight/`` imports an HTTP or socket library.

Target and LLM traffic are separate channels: each has its own destination policy, limits, rate bucket and
health state. They share the kill switch, the policy check and the audit log.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import itertools
import json
import re
import socket
import threading
import time
import unicodedata
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from http.cookiejar import CookieJar, DefaultCookiePolicy
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import quote, unquote_to_bytes, urlsplit

import httpx

from . import ceiling
from .approval import (
    STATE_CHANGING,
    ApprovalQueue,
    PlanApprovals,
    PlanUse,
    ReservedActions,
    amount_of,
    binding_digest,
    template_regex,
)
from .audit import AuditLog, ChainReader
from .errors import (
    ApprovalRequired,
    DuplicateRequest,
    GatewayError,
    PolicyError,
    RateLimitExceeded,
    RequestRejected,
    ScopeViolation,
    TransportError,
)
from .killswitch import KillSwitch, KillSwitchEngaged
from .limits import Channel, Limits, PolicyIntegrity, yaml_map
from .redaction import (
    is_sensitive_key,
    learn,
    learn_json,
    redact_headers,
    redact_json,
    redact_text,
    redact_url,
)

SAFETY_DIR = Path(__file__).resolve().parent
_PKG = SAFETY_DIR.parent
# Other files that decide what is tested, hidden or reported. Hash-checked together with the safety policies.
DECISION_FILES = {
    "ceiling": SAFETY_DIR / "ceiling.py",
    "sensitive_fields": _PKG / "execution" / "sensitive_fields.yaml",
    "llm": _PKG / "llm" / "llm.yaml",
    "severity": _PKG / "triage" / "severity.yaml",
    "ownership": _PKG / "triage" / "ownership.yaml",
    "fixes": _PKG / "reporting" / "fixes.yaml",
    "knowledge": _PKG / "knowledge" / "knowledge.yaml",
    "inventory": _PKG / "inventory" / "inventory.yaml",
}
USER_AGENT = "Preflight-DAST/0.1 (authorized test of synthetic target)"
REPLAY_CACHE = 256  # responses kept for idempotent replay
# Used idempotency keys remembered. The oldest is forgotten beyond this, so memory and the time per send stay
# flat on long runs. ApiClient makes a fresh random key per call and reuses it only for that call's
# approval rounds (minutes), so a key this many requests old is never legitimately sent again.
KEYS_MAX = 100_000

_BAD_URL_CHARS = re.compile(r"[\s\x00-\x1f\x7f\\]")
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_PATH_SAFE = "/:@!$&()*+,=-._~"
_DEFAULT_PORTS = {"http": 80, "https": 443}
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z")
_BAD_HEADER_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{8,128}\Z")
_COOKIE_ATTRIBUTES = frozenset({"path", "domain", "expires", "max-age", "samesite"})
# Headers that could re-route a request, change its method after our checks, or smuggle in a second one.
_BANNED_HEADERS = frozenset({
    "host", "connection", "content-length", "transfer-encoding", "te", "trailer", "upgrade", "expect",
    "keep-alive", "proxy-authorization", "proxy-connection", "accept-encoding",
    "x-http-method", "x-http-method-override", "x-method-override", "x-original-url", "x-rewrite-url",
})
_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

Resolver = Callable[[str, int], Iterable[str]]


# -- destination policy ---------------------------------------------------------------------


@dataclass(frozen=True)
class Destination:
    """A checked URL in canonical form. Only this form is approved, logged and sent."""

    method: str
    scheme: str
    host: str
    port: int
    path: str  # decoded once; the reserved and forbidden rules match on this
    target: str  # encoded path plus query, exactly as sent

    @property
    def netloc(self) -> str:
        return self.host if self.port == _DEFAULT_PORTS[self.scheme] else f"{self.host}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.netloc}{self.target}"


def canonicalise(method: str, url: str, params: Mapping[str, Any] | None = None) -> Destination:
    """Parse ``url`` strictly or raise ScopeViolation. Never resolves or connects.

    Anything two parsers could read differently is refused, not repaired: non-ASCII characters, encoded
    slashes, double encoding, dot or empty segments, path parameters and fragments.
    """
    if not isinstance(url, str) or not url.isascii() or _BAD_URL_CHARS.search(url):
        raise ScopeViolation("illegal characters in URL")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ScopeViolation("malformed URL") from None
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS:
        raise ScopeViolation(f"scheme {scheme!r} not allowed")
    if "@" in parts.netloc:
        raise ScopeViolation("credentials in URL not allowed")
    if not host:
        raise ScopeViolation("URL has no host")
    if "#" in url:
        raise ScopeViolation("URL fragments are not allowed")
    return Destination(method.upper(), scheme, host, _DEFAULT_PORTS[scheme] if port is None else port,
                       *_canonical_target(parts.path, parts.query, params))


def _canonical_target(raw_path: str, raw_query: str, params: Mapping[str, Any] | None) -> tuple[str, str]:
    if _BAD_PERCENT.search(raw_path):
        raise ScopeViolation("malformed percent-encoding in path")
    try:
        path = unquote_to_bytes(raw_path or "/").decode("utf-8")
    except UnicodeDecodeError:
        raise ScopeViolation("path is not valid UTF-8") from None
    if re.search(r"%(2f|5c)", raw_path, re.IGNORECASE) or re.search(r"%[0-9A-Fa-f]{2}", path):
        raise ScopeViolation("ambiguous encoding in path (encoded slash or double encoding)")
    if (not path.startswith("/") or not path.isprintable() or "\\" in path or ";" in path
            or unicodedata.normalize("NFKC", path) != path):
        raise ScopeViolation("illegal characters in path")
    segments = path.split("/")[1:]
    if any(x in (".", "..") for x in segments) or "" in segments[:-1]:
        raise ScopeViolation("dot or empty segments in path are not allowed")
    query = str(httpx.QueryParams(raw_query).merge(params or {}))
    return path, quote(path, safe=_PATH_SAFE) + (f"?{query}" if query else "")


def _check(dest: Destination, allowed: ceiling.Ceiling, where: str) -> None:
    if dest.scheme not in allowed.schemes:
        raise ScopeViolation(f"scheme {dest.scheme!r} is outside {where}")
    if dest.host not in allowed.hosts:
        raise ScopeViolation(f"host {dest.host!r} is outside {where}")
    if dest.port not in allowed.ports:
        raise ScopeViolation(f"port {dest.port} is outside {where}")
    if dest.method not in allowed.methods:
        raise ScopeViolation(f"method {dest.method} is outside {where}")
    if allowed.paths is not None and dest.path not in allowed.paths:
        raise ScopeViolation(f"path {dest.path} is outside {where}")


def check_target_ceiling(dest: Destination) -> None:
    _check(dest, ceiling.TARGET, "the hard ceiling")
    if any(p.search(dest.path) for p in ceiling.FORBIDDEN_TARGET_PATHS):
        raise ScopeViolation(f"path {dest.path} is never allowed: the agent may not change the build")


def _only_narrows(setting: str, asked: frozenset, most: frozenset) -> None:
    if extra := asked - most:
        raise PolicyError(f"scope.yaml may only narrow the hard ceiling; {setting} asks for "
                          f"{sorted(map(str, extra))}")


@dataclass(frozen=True)
class LlmPolicy:
    """Where LLM calls may go. Separate from the target scope; no host is allowed by default."""

    hosts: frozenset[str] = frozenset()
    ports: frozenset[int] = frozenset({443})

    def __post_init__(self) -> None:
        _only_narrows("llm_hosts", self.hosts, ceiling.LLM.hosts)
        _only_narrows("llm_ports", self.ports, ceiling.LLM.ports)

    def check(self, method: str, url: str, params: Mapping[str, Any] | None = None) -> Destination:
        dest = canonicalise(method, url, params)
        _check(dest, ceiling.LLM, "the LLM ceiling")
        _check(dest, ceiling.LLM._replace(hosts=self.hosts, ports=self.ports),
               "the LLM allowlist (llm_hosts is empty by default)")
        return dest


_SCOPE_KEYS = frozenset({"allowed_hosts", "allowed_ports", "allowed_schemes", "allowed_methods",
                         "allowed_path_prefixes", "read_only_paths", "llm_hosts", "llm_ports"})
READ_ONLY_METHODS = frozenset({"GET", "HEAD"})


@dataclass(frozen=True)
class Scope:
    """What ``scope.yaml`` allows on the target. It can only be a subset of ``ceiling.TARGET``."""

    hosts: frozenset[str]
    ports: frozenset[int]
    schemes: frozenset[str]
    methods: frozenset[str]
    path_prefixes: tuple[str, ...] = ("/",)
    llm: LlmPolicy = LlmPolicy()
    # Test-harness paths ("/_..."), such as the synthetic mailbox, that may be read and never written.
    # Any other harness path is refused.
    read_only_paths: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        _only_narrows("allowed_hosts", self.hosts, ceiling.TARGET.hosts)
        _only_narrows("allowed_ports", self.ports, ceiling.TARGET.ports)
        _only_narrows("allowed_schemes", self.schemes, ceiling.TARGET.schemes)
        _only_narrows("allowed_methods", self.methods, ceiling.TARGET.methods)
        if not all(p.startswith("/") for p in self.path_prefixes):
            raise PolicyError("scope.yaml: allowed_path_prefixes must start with '/'")
        if not all(p.startswith("/_") for p in self.read_only_paths):
            raise PolicyError("scope.yaml: read_only_paths are test-harness paths and must start with '/_'")

    @classmethod
    def from_file(cls, path: Path | str) -> Scope:
        return cls.from_raw(yaml_map(Path(path).read_text(encoding="utf-8"), "scope.yaml"))

    @classmethod
    def from_raw(cls, raw: dict[str, Any]) -> Scope:
        if unknown := set(raw) - _SCOPE_KEYS:
            raise PolicyError(f"scope.yaml has unknown settings: {sorted(map(str, unknown))}")
        if bad := [k for k, v in raw.items() if not isinstance(v, list)]:
            raise PolicyError(f"scope.yaml: these settings must be lists: {sorted(bad)}")
        # An empty list would quietly allow nothing (or, for a typo'd file, fall back to a default), so a
        # scope that names no host or port, or empties another list, is a broken file, not a policy.
        empty = {k for k in ("allowed_hosts", "allowed_ports") if not raw.get(k)}
        empty |= {k for k, v in raw.items() if k != "llm_hosts" and v == []}
        if empty:
            raise PolicyError(f"scope.yaml: these settings must not be empty or missing: {sorted(empty)}")
        try:
            return cls(
                frozenset(str(h).lower() for h in raw.get("allowed_hosts", [])),
                frozenset(int(p) for p in raw.get("allowed_ports", [])),
                frozenset(str(s).lower() for s in raw.get("allowed_schemes", ["http"])),
                frozenset(str(m).upper() for m in raw.get("allowed_methods", ["GET"])),
                tuple(str(p) for p in raw.get("allowed_path_prefixes", ["/"])),
                LlmPolicy(frozenset(str(h).lower() for h in raw.get("llm_hosts", [])),
                          frozenset(int(p) for p in raw.get("llm_ports", [443]))),
                read_only_paths=frozenset(str(p) for p in raw.get("read_only_paths", [])),
            )
        except (TypeError, ValueError) as exc:
            raise PolicyError(f"scope.yaml is invalid: {exc}") from exc

    def check(self, method: str, url: str, params: Mapping[str, Any] | None = None) -> Destination:
        """Return the canonical destination or raise ScopeViolation. Never resolves or connects."""
        dest = canonicalise(method, url, params)
        check_target_ceiling(dest)
        _check(dest, ceiling.Ceiling(self.schemes, self.hosts, self.ports, self.methods),
               "the approved scope")
        bases = [p.rstrip("/") for p in self.path_prefixes]
        if not any(dest.path == b or dest.path.startswith(b + "/") for b in bases):
            raise ScopeViolation(f"path {dest.path} is outside the approved scope")
        if dest.path.startswith("/_"):
            if dest.path not in self.read_only_paths:
                raise ScopeViolation(f"path {dest.path} is a test-harness path that scope.yaml does not list")
            if dest.method not in READ_ONLY_METHODS:
                raise ScopeViolation(f"path {dest.path} is read-only in scope.yaml: {dest.method} refused")
        return dest


def system_resolver(host: str, port: int) -> list[str]:
    return [str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def address_allowed(host: str, address: str) -> bool:
    """Whether ``host`` may live at ``address``. Stops DNS from pointing an allowed name elsewhere."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if host in ceiling.LLM.hosts:
        return ip.is_global
    # A Compose service lives on a private bridge network, never on loopback, link-local or the internet.
    return host in ceiling.DOCKER_HOSTS and any(ip in net for net in _PRIVATE_NETS)


# -- the gateway ----------------------------------------------------------------------------


@dataclass(frozen=True)
class GatewayResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_ms: float
    request_id: str
    url: str
    truncated: bool = False  # the body was longer than max_response_bytes
    replayed: bool = False  # answered from memory: this idempotency key was already sent

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class _Attempt:
    """One use of an idempotency key (or of no key)."""

    fingerprint: str
    maybe_delivered: bool = False
    response: GatewayResponse | None = None


class Gateway:
    def __init__(
        self,
        *,
        out_dir: Path | str = "out",
        scope_path: Path | str = SAFETY_DIR / "scope.yaml",
        limits_path: Path | str = SAFETY_DIR / "limits.yaml",
        reserved_path: Path | str = SAFETY_DIR / "reserved_actions.yaml",
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        wall_clock: Callable[[], float] = time.time,
        resolver: Resolver = system_resolver,
    ):
        out = Path(out_dir)
        self._clock, self._sleep, self._resolver = clock, sleep, resolver
        self.killswitch = KillSwitch(out / "KILL")
        torn = AuditLog.set_aside_torn_tail(out / "audit.jsonl")  # a crash mid-write, nothing else
        # Read the log once: the pass that verifies the chain also collects the approvals and plan approvals
        # on it, and the reader then follows only what is appended later. Reading it from the chain means
        # putting back an old approvals.json or plan_approvals.json does not revive a used approval or
        # refill a budget, and a plan approval counts only with its grant on it.
        self._chain, self._chain_lock = ChainReader(out / "audit.jsonl"), threading.Lock()
        self._spent: set[str] = set()
        self._plans: dict[str, dict[str, Any]] = {}  # plan approval id -> what the chain says about it
        chain = AuditLog.verify(out / "audit.jsonl", reader=self._chain, on_entry=self._absorb)
        if not chain.ok:
            self.killswitch.engage(f"audit log tampered: {chain.error}", by="gateway", record=False)
            raise PolicyError(f"audit log failed verification ({chain.error}). Keep {out} as evidence and "
                              "start the next run with an empty out_dir")
        self.audit = AuditLog(out / "audit.jsonl", wall_clock)
        if torn:
            self.audit.append("recovered_torn_line", bytes=len(torn), sha256=hashlib.sha256(torn).hexdigest(),
                              moved_to="audit.jsonl.torn")
        try:
            llm_limits = self._load_policies(Path(scope_path), Path(limits_path), Path(reserved_path))
        except PolicyError as exc:
            self.killswitch.engage(f"policy refused: {exc}", by="gateway", record=False)
            self.audit.append("policy_refused", detail=str(exc))
            raise
        self.approvals = ApprovalQueue(out / "approvals.json", self.reserved.ttl_s, wall_clock, self.audit)
        self.plan_approvals = PlanApprovals(out / "plan_approvals.json", wall_clock, self.audit)
        self._sync_chain()
        self._channels = {"target": Channel(self.limits, clock), "llm": Channel(llm_limits, clock)}
        self._keys: OrderedDict[str, _Attempt] = OrderedDict()  # oldest first
        self._answered: deque[_Attempt] = deque()  # attempts whose response is kept, oldest first
        self._keys_lock = threading.Lock()
        self._together = threading.local()  # this thread's release gate (see released_together)
        self._ids = itertools.count(1)
        self.stats = {"sent": 0, "refused": 0, "held": 0}
        self._client = httpx.Client(
            transport=transport, timeout=self.limits.timeout_s, follow_redirects=False,
            trust_env=False, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
            # Store no cookies: one persona's session must never ride along on another's request.
            cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
        )
        self.audit.append("gateway_start", policy_sha256=self._integrity.hashes,
                          rate={"start_rps": self.limits.rps, "max_rps": self.limits.max_rps},
                          scope={"hosts": sorted(self.scope.hosts),
                                 "ports": sorted(self.scope.ports),
                                 "llm_hosts": sorted(self.scope.llm.hosts)})

    def _load_policies(self, scope: Path, limits: Path, reserved: Path) -> Limits:
        """Read, hash and validate every policy file. Returns the LLM channel's limits."""
        self._integrity = PolicyIntegrity(
            {"scope": scope, "limits": limits, "reserved_actions": reserved, **DECISION_FILES})
        for name in ("scope", "limits", "reserved_actions"):  # an empty or comment-only file is not a policy
            if not self._integrity.raw(name):
                raise PolicyError(f"{name}.yaml is empty")
        self.scope = Scope.from_raw(self._integrity.raw("scope"))
        raw = self._integrity.raw("limits")
        self.limits = Limits.from_raw(raw)
        if "llm" in raw and not isinstance(raw["llm"], dict):
            raise PolicyError("limits.yaml: llm must be a mapping")
        try:
            self.reserved = ReservedActions.from_raw(self._integrity.raw("reserved_actions"))
        except (AttributeError, KeyError, TypeError, ValueError, re.error) as exc:
            raise PolicyError(f"reserved_actions.yaml is invalid: {exc}") from exc
        if not 0 < self.reserved.ttl_s <= ceiling.LIMITS_MAX["approval_ttl_s"]:
            raise PolicyError("reserved_actions.yaml: approval_ttl_seconds must be above 0 and at most "
                              f"{ceiling.LIMITS_MAX['approval_ttl_s']}")
        return Limits.from_raw(raw["llm"], "limits.yaml: llm") if raw.get("llm") else self.limits

    def rate(self, channel: str = "target") -> float:
        """Requests a second the channel allows right now (the adaptive rate; see ``limits.AdaptiveRate``)."""
        return self._channels[channel].rate.current

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Gateway:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- public API -----------------------------------------------------------------------
    def send(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        content: bytes | None = None,
        params: Mapping[str, Any] | None = None,
        actor: str = "agent",
        purpose: str = "",
        approval_id: str | None = None,
        channel: str = "target",
        idempotency_key: str | None = None,
        plan: str | None = None,
        plan_approval_id: str | None = None,
    ) -> GatewayResponse:
        """Send one request. A refusal raises a GatewayError or KillSwitchEngaged and sends nothing.

        ``idempotency_key`` makes a retry safe: a key is transmitted at most once. Repeating the same
        request returns the first response; a different request under the same key is refused. The key is
        never put on the wire, so it cannot change how the target behaves under test.

        ``plan`` names the check plan this request belongs to and ``plan_approval_id`` the plan approval it
        asks to be covered by. Both only ever let a reserved request through when a person granted that plan
        approval and the request is inside its binding; otherwise it is held as usual.
        """
        method = method.upper()
        rid = f"req-{next(self._ids):06d}"
        ctx = {"id": rid, "actor": actor, "purpose": purpose, "method": method,
               "url": redact_url(str(url)[:2048]), "channel": channel}
        if idempotency_key is not None:
            ctx["idempotency_key"] = str(idempotency_key)[:128]
        if plan:
            ctx["plan"] = str(plan)[:200]

        self._guard_kill(ctx)
        self._guard_integrity(ctx)
        try:
            dest = self._destination(channel, method, url, params)
            ch = self._channels[channel]
            body, hdrs = self._prepare(ch.limits, dest, json_body, content, headers)
            if idempotency_key is not None and not _IDEMPOTENCY_KEY.match(str(idempotency_key)):
                raise RequestRejected("idempotency key must be 8 to 128 letters, digits or . _ : -")
        except GatewayError as exc:
            self._refuse(ctx, exc)
            raise
        self._learn_secrets(hdrs, body)
        ctx["url"] = redact_url(dest.url)
        fp = ApprovalQueue.fingerprint(method, dest.url, None, body, hdrs)

        if idempotency_key is not None and (earlier := self._replay(idempotency_key, fp, ctx)):
            return earlier
        rule, via, card = (self._guard_approval(dest, fp, body, approval_id, plan_approval_id, ctx)
                           if channel == "target" else (None, "", {}))

        self._pace(ch, ctx)  # wait for a token first: a request waiting for one holds no slot
        with self._slot(ch, ctx):
            self._guard_kill(ctx)
            self._guard_integrity(ctx)  # the wait may have been long
            address = self._resolve(dest, ctx)
            with self._own_key(idempotency_key, fp, ctx) as attempt:
                if rule is not None and via == "plan":
                    self._spend_plan(str(plan_approval_id), rule, dest, fp, ctx, card)
                elif rule is not None:
                    self._spend_approval(approval_id, rule, fp, ctx, card)
                self._guard_kill(ctx)  # last check, immediately before the bytes leave
                return self._transmit(ch, dest, address, hdrs, body, ctx, attempt)

    # -- guards ---------------------------------------------------------------------------
    def _refuse(self, ctx: dict, exc: Exception) -> None:
        self.stats["refused"] += 1
        self.audit.append("refused", reason=type(exc).__name__, detail=str(exc), **ctx)

    @contextlib.contextmanager
    def released_together(self, gate: threading.Barrier, wait_s: float = 5.0) -> Iterator[None]:
        """Requests this thread sends inside the block wait at the wire until every party of ``gate`` has
        passed every check (scope, approvals, budget, rate limit, audit), then leave at the same moment.

        For a race check: two copies must reach the target together, and the gateway's own bookkeeping
        (audit writes forced to disk, one at a time) would otherwise space them apart by however slow the
        disk is. Nothing is skipped: each copy is checked and recorded before it waits, the kill switch is
        checked again after the wait, and a copy whose partner never arrives is not sent at all."""
        self._together.gate, self._together.wait_s = gate, wait_s
        try:
            yield
        finally:
            self._together.gate = None

    def _release_together(self, ctx: dict, attempt: _Attempt) -> None:
        gate = getattr(self._together, "gate", None)
        if gate is None:
            return
        try:
            gate.wait(timeout=self._together.wait_s)
        except threading.BrokenBarrierError:
            attempt.maybe_delivered = False
            self.audit.append("response", id=ctx["id"], error="NotSent",
                              detail="a copy meant to leave together did not get through; this one is "
                                     "not sent")
            raise TransportError("the copies meant to leave together did not all get through") from None
        self._guard_kill(ctx)  # the kill switch may have been pressed while this copy waited

    def _guard_kill(self, ctx: dict) -> None:
        if self.killswitch.is_engaged():
            exc = KillSwitchEngaged(self.killswitch.reason())
            self._refuse(ctx, exc)
            raise exc

    def _trip(self, reason: str, ctx: dict) -> None:
        self.killswitch.engage(reason, by="gateway", record=False)
        self.audit.append("killswitch", reason=reason)
        self._guard_kill(ctx)

    def _guard_integrity(self, ctx: dict) -> None:
        if changed := self._integrity.changed():
            self._trip(f"policy file tampered: {changed}", ctx)

    def _destination(self, channel: str, method: str, url: str,
                     params: Mapping[str, Any] | None) -> Destination:
        if channel == "target":
            dest = self.scope.check(method, url, params)
            check_target_ceiling(dest)  # again, in case ``scope`` was swapped for something laxer
            return dest
        if channel == "llm":
            return self.scope.llm.check(method, url, params)
        raise ScopeViolation(f"unknown channel {channel!r}")

    @staticmethod
    def _prepare(limits: Limits, dest: Destination, json_body: Any, content: bytes | None,
                 headers: Mapping[str, str] | None) -> tuple[bytes, dict[str, str]]:
        hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
        names = [k.lower() for k in hdrs]
        if banned := _BANNED_HEADERS.intersection(names):
            raise RequestRejected(f"headers not allowed: {sorted(banned)}")
        if len(names) != len(set(names)):
            raise RequestRejected("duplicate headers are not allowed")
        for k, v in hdrs.items():
            if not _HEADER_NAME.match(k) or _BAD_HEADER_VALUE.search(v):
                raise RequestRejected(f"illegal characters in header {k[:40]!r}")
        if json_body is not None and content is not None:
            raise RequestRejected("give json_body or content, not both")
        body = content if content is not None else b""
        if json_body is not None:
            body = json.dumps(json_body, separators=(",", ":")).encode()
            if "content-type" not in names:
                hdrs["Content-Type"] = "application/json"
        header_size = sum(len(k) + len(v) for k, v in hdrs.items())
        for what, size, most in (("URL", len(dest.url), limits.max_url),
                                 ("headers", header_size, limits.max_headers),
                                 ("body", len(body), limits.max_body)):
            if size > most:
                raise RequestRejected(f"{what} of {size} bytes exceeds {most}")
        return body, hdrs

    @staticmethod
    def _learn_secrets(headers: Mapping[str, str], body: bytes) -> None:
        """Remember the credentials in an exchange so they are masked wherever they appear later."""
        for name, value in headers.items():
            name = name.lower()
            if name == "authorization":
                learn(value, value.split(" ", 1)[-1])
            elif name in ("cookie", "set-cookie"):
                for pair in re.split(r";\s*|,\s*(?=[^;,\s=]+=)", value):
                    key, _, secret = pair.partition("=")
                    if key.strip().lower() not in _COOKIE_ATTRIBUTES:
                        learn(secret)
            elif re.search(r"token|secret|key|csrf", name) or is_sensitive_key(name):
                learn(value)  # masked in its own header already; learned so an echo is masked too
        with contextlib.suppress(ValueError, RecursionError):
            learn_json(json.loads(body))

    # -- approvals ------------------------------------------------------------------------
    def _guard_approval(self, dest: Destination, fp: str, body: bytes, approval_id: str | None,
                        plan_approval_id: str | None, ctx: dict) -> tuple[str | None, str, dict]:
        """(rule, "single" | "plan", card) if a human approved this request or a granted plan approval covers
        it, (None, "", {}) if no rule applies. Else hold it for a single-request approval."""
        rule = self.reserved.match(dest.method, dest.path)
        if rule is None:
            return None, "", {}
        card = self._card(dest, body, ctx)
        if approval_id:
            spent = approval_id in self._spent  # read before the file, which is updated first
            if self.approvals.is_approved(approval_id, fp):
                if spent:
                    self._trip(f"approval queue tampered: {approval_id} was already used", ctx)
                return rule, "single", card
        outside = ""
        if plan_approval_id:
            outside = self._plan_refusal(plan_approval_id, rule, dest, ctx)
            if not outside:
                return rule, "plan", card
        self._hold(rule, fp, ctx, card, plan_approval_id, outside)

    def _hold(self, rule: str, fp: str, ctx: dict, card: dict, plan_approval_id: str | None = None,
              outside: str = "") -> NoReturn:
        rec = self.approvals.request(rule, ctx["method"], ctx["url"], fp, ctx["actor"], ctx["purpose"], card)
        self.stats["held"] += 1
        extra = {"plan_approval_id": plan_approval_id, "outside_plan": outside} if plan_approval_id else {}
        self.audit.append("held", approval_id=rec["id"], rule=rule, status=rec["status"], **extra, **ctx)
        raise ApprovalRequired(rec["id"], rule)

    def _spend_approval(self, approval_id: str | None, rule: str, fp: str, ctx: dict, card: dict) -> None:
        """Spend it only now, so a request refused while waiting does not waste a human decision."""
        rec = self.approvals.claim(approval_id, fp) if approval_id else None
        if rec is None:  # it expired while waiting, or another caller used it first
            self._hold(rule, fp, ctx, card)
        self._spent.add(approval_id)
        self.audit.append("approval_used", approval_id=approval_id, rule=rule, approved_by=rec["decided_by"],
                          approved_at=rec["decided"], fingerprint=fp, **ctx)

    @staticmethod
    def _card(dest: Destination, body: bytes, ctx: dict) -> dict[str, Any]:
        """What the person deciding sees besides method and URL: persona, path, redacted body, amount."""
        try:
            data = json.loads(body) if body else None
        except ValueError:
            data = None
        if data is not None:
            shown = json.dumps(redact_json(data))[:300]
        else:
            shown = redact_text(body.decode("utf-8", errors="replace"), 300) if body else ""
        return {"persona": ctx["actor"], "path": redact_url(dest.path), "body": shown,
                "amount": amount_of(data)}

    # -- plan approvals -------------------------------------------------------------------
    def request_plan_approval(self, *, plan: str, version: str, check: str, label: str,
                              endpoints: Iterable[Mapping[str, Any]], personas: Iterable[str], budget: int,
                              variations: Iterable[str] = (), actor: str = "agent") -> dict | None:
        """Ask a person to approve the reserved requests of one check plan at once. Agent code may call this;
        only a person grants it (``PlanApprovals.approve`` from the control room or the approval CLI).

        The rule of each endpoint comes from reserved_actions.yaml, never from the caller; an endpoint that
        hits no rule is dropped. The budget is capped at ``PLAN_APPROVAL_MAX_BUDGET`` and the lifetime at
        ``PLAN_APPROVAL_MAX_TTL_S`` (and at approval_ttl_seconds). Returns the record (pending, or the live
        one with the same binding), or None when nothing in the plan needs an approval.
        """
        eps: dict[tuple[str, str], dict[str, Any]] = {}
        for e in endpoints:
            method, template = str(e["method"]).upper(), str(e["template"])
            if (method not in ceiling.TARGET.methods or not template.startswith("/")
                    or not template.isprintable() or any(c in template for c in "?# ")):
                raise ValueError(f"not a method and path template: {method} {template}"[:200])
            rule = self.reserved.match(method, template)
            if rule is not None and (method, template) not in eps:
                eps[(method, template)] = {"method": method, "template": template, "rule": rule,
                                           "example_body": redact_json(e.get("example_body")),
                                           "amount": amount_of(e.get("example_body"))}
        if not eps:
            return None
        binding = {
            "plan": str(plan)[:200], "version": str(version)[:80], "check": str(check)[:80],
            "label": str(label)[:300], "endpoints": [eps[k] for k in sorted(eps)],
            "rules": sorted({e["rule"] for e in eps.values()}),
            "personas": sorted({str(p)[:120] for p in personas if p})[:20],
            "budget": max(1, min(int(budget), ceiling.PLAN_APPROVAL_MAX_BUDGET)),
            "ttl_s": min(self.reserved.ttl_s, ceiling.PLAN_APPROVAL_MAX_TTL_S),
            "variations": [str(v)[:200] for v in variations][:8],
        }

        def on_chain(new: dict) -> None:  # before the record is saved: on the chain before anyone can decide
            self.audit.append("plan_approval_requested", approval_id=new["id"], actor=actor,
                              binding_sha256=new["binding_sha256"], **binding)

        rec = self.plan_approvals.request(binding, actor, on_new=on_chain)
        self._sync_chain()
        return rec

    def close_plan_approval(self, approval_id: str, reason: str = "") -> None:
        """End a plan approval early (its check is done). Only ever narrows: it is never usable again."""
        facts = self._plan_facts(approval_id)
        if facts is None or facts["closed"]:
            return
        rec = self.plan_approvals.close(approval_id)
        self.audit.append("plan_approval_closed", approval_id=approval_id, plan=facts["plan"],
                          used=max(facts["used"], (rec or {}).get("used", 0)), budget=facts["budget"],
                          reason=reason[:200])
        self._sync_chain()

    def _sync_chain(self) -> None:
        """Read what other writers (the control room, the CLI) appended since the last look."""
        with self._chain_lock:
            for e in self._chain.follow():
                self._absorb(e)

    def _absorb(self, e: dict[str, Any]) -> None:
        """Note what one audit entry says about approvals and plan approvals."""
        d, event = e["data"], e["event"]
        pid = d.get("approval_id")
        if event == "approval_used":
            self._spent.add(pid)
        elif event == "plan_approval_requested":
            self._plans.setdefault(pid, {"sha": d.get("binding_sha256"), "plan": d.get("plan"),
                                         "budget": d.get("budget"), "granted_at": None, "by": None,
                                         "used": 0, "closed": False})
        elif (facts := self._plans.get(pid)) is None:
            return
        elif (event == "human_decision" and d.get("action") == "approve_plan"
              and d.get("binding_sha256") == facts["sha"] and facts["granted_at"] is None):
            facts.update(granted_at=e["ts"], by=d.get("by"))
        elif event == "plan_approval_used":
            facts["used"] += 1
        elif event == "plan_approval_closed":
            facts["closed"] = True

    def _plan_facts(self, approval_id: str) -> dict[str, Any] | None:
        self._sync_chain()
        with self._chain_lock:
            facts = self._plans.get(approval_id)
            return dict(facts) if facts else None

    def _plan_use(self, rule: str, dest: Destination, ctx: dict) -> PlanUse:
        return PlanUse(ctx.get("plan", ""), rule, dest.method, dest.path, ctx["actor"], "?" in dest.target)

    def _plan_refusal(self, approval_id: str, rule: str, dest: Destination, ctx: dict) -> str:
        """Why this plan approval does not cover the request ("" when it does)."""
        facts = self._plan_facts(approval_id)
        if facts is None:
            return "no such plan approval was requested through the gateway"
        if facts["closed"]:
            return "plan approval was closed"
        if isinstance(facts["budget"], int) and facts["used"] >= facts["budget"]:
            return f"plan approval budget of {facts['budget']} reserved requests is spent"
        rec = self.plan_approvals.get(approval_id)
        if rec is None:
            return "plan approval is spent, closed or expired"
        if rec.get("binding_sha256") != facts["sha"] or binding_digest(rec["binding"]) != facts["sha"]:
            self._trip(f"plan approval tampered: the binding of {approval_id} changed after it was requested",
                       ctx)
        return self.plan_approvals.refusal(rec, self._plan_use(rule, dest, ctx), facts["granted_at"],
                                           facts["used"])

    def _spend_plan(self, approval_id: str, rule: str, dest: Destination, fp: str, ctx: dict,
                    card: dict) -> None:
        """Spend one unit of the budget now, in one locked step; if that fails, hold the request."""
        facts = self._plan_facts(approval_id) or {}
        use = self._plan_use(rule, dest, ctx)
        rec = (self.plan_approvals.use(approval_id, use, facts.get("granted_at"), facts.get("used", 0),
                                       facts.get("sha")) if facts and not facts["closed"] else None)
        if rec is None:  # spent by another caller, expired or closed while this request waited
            self._hold(rule, fp, ctx, card, approval_id, "plan approval could not be spent")
        b = rec["binding"]
        template = next(e["template"] for e in b["endpoints"] if e["method"] == dest.method
                        and e["rule"] == rule and template_regex(e["template"]).fullmatch(dest.path))
        self.audit.append("plan_approval_used", approval_id=approval_id, rule=rule, template=template,
                          persona=ctx["actor"], used=rec["used"], budget=b["budget"],
                          left=b["budget"] - rec["used"], approved_by=rec["decided_by"],
                          approved_at=facts["granted_at"], fingerprint=fp, **ctx)
        self._sync_chain()

    # -- idempotency ----------------------------------------------------------------------
    def _replay(self, key: str, fp: str, ctx: dict) -> GatewayResponse | None:
        with self._keys_lock:
            earlier = self._keys.get(key)
        if earlier is None:
            return None
        if earlier.fingerprint == fp and earlier.response is not None:
            self.audit.append("idempotent_replay", original=earlier.response.request_id, **ctx)
            return replace(earlier.response, replayed=True)
        exc = DuplicateRequest(
            "this idempotency key was used for a different request" if earlier.fingerprint != fp else
            "this request was already sent and its result is not available; not sending it twice")
        self._refuse(ctx, exc)
        raise exc

    @contextlib.contextmanager
    def _own_key(self, key: str | None, fp: str, ctx: dict) -> Iterator[_Attempt]:
        """Hold ``key`` while sending. Free it again only if a repeat cannot act twice on the target."""
        attempt = _Attempt(fp)
        if key is None:
            yield attempt
            return
        with self._keys_lock:
            taken = self._keys.setdefault(key, attempt) is not attempt
            while len(self._keys) > KEYS_MAX:
                self._keys.popitem(last=False)[1].response = None
        if taken:
            exc = DuplicateRequest("a request with this idempotency key is already being sent")
            self._refuse(ctx, exc)
            raise exc
        try:
            yield attempt
        finally:
            with self._keys_lock:
                if attempt.response is None and not (attempt.maybe_delivered
                                                     and ctx["method"] in STATE_CHANGING):
                    self._keys.pop(key, None)
                elif attempt.response is not None:
                    self._answered.append(attempt)
                    while len(self._answered) > REPLAY_CACHE:
                        self._answered.popleft().response = None  # the key itself stays used

    # -- waiting --------------------------------------------------------------------------
    @contextlib.contextmanager
    def _slot(self, ch: Channel, ctx: dict) -> Iterator[None]:
        while not ch.slots.acquire(timeout=0.25):
            self._guard_kill(ctx)
        try:
            yield
        finally:
            ch.slots.release()

    def _pace(self, ch: Channel, ctx: dict) -> None:
        """Wait for a rate-limit token and for any health backoff, staying kill-switch aware."""
        try:
            wait = ch.bucket.reserve(ch.limits.max_wait_s)
        except RateLimitExceeded as exc:
            self._refuse(ctx, exc)
            raise
        if wait:
            self._interruptible_sleep(wait, ctx)
        while backoff := ch.health.remaining():  # a parallel response may extend it meanwhile
            self.audit.append("backoff_wait", wait_s=round(backoff, 3), **ctx)
            self._interruptible_sleep(backoff, ctx)

    def _interruptible_sleep(self, seconds: float, ctx: dict) -> None:
        end = self._clock() + seconds
        while (left := end - self._clock()) > 0:
            self._guard_kill(ctx)
            self._sleep(min(0.25, left))

    # -- the one place bytes leave --------------------------------------------------------
    def _resolve(self, dest: Destination, ctx: dict) -> str:
        """Choose the address to connect to. Loopback never uses DNS; other names must resolve in bounds."""
        if dest.host in ceiling.LOOPBACK_HOSTS:
            return "127.0.0.1"
        try:
            addresses = list(self._resolver(dest.host, dest.port))
        except (OSError, UnicodeError) as exc:
            failed = TransportError(f"cannot resolve {dest.host}: {type(exc).__name__}")
            self._refuse(ctx, failed)
            raise failed from exc
        if not addresses or not all(address_allowed(dest.host, a) for a in addresses):
            refused = ScopeViolation(f"{dest.host} resolves to an address outside its allowed network")
            self._refuse(ctx, refused)
            raise refused
        return addresses[0]

    def _transmit(self, ch: Channel, dest: Destination, address: str, hdrs: dict[str, str], body: bytes,
                  ctx: dict, attempt: _Attempt) -> GatewayResponse:
        rid, limits = ctx["id"], ch.limits
        # Connect to the checked address, not the name: a second DNS lookup could answer differently.
        ip = f"[{address}]" if ":" in address else address
        request = self._client.build_request(
            dest.method, f"{dest.scheme}://{ip}:{dest.port}{dest.target}",
            headers={**hdrs, "Host": dest.netloc}, content=body or None, timeout=limits.timeout_s,
            extensions={"sni_hostname": dest.host},
        )
        if request.url.raw_path.decode("ascii") != dest.target:
            changed = RequestRejected("the HTTP library would send a different path than was checked")
            self._refuse(ctx, changed)
            raise changed
        self.audit.append(
            "request", headers=redact_headers(hdrs),
            body=redact_text(body.decode("utf-8", errors="replace"),
                             300 if ctx["channel"] == "llm" else 1000) if body else "", **ctx,
        )
        self._release_together(ctx, attempt)
        self.stats["sent"] += 1
        start = self._clock()
        attempt.maybe_delivered = True
        try:
            status, rheaders, data, truncated = self._exchange(request, limits, start)
        except KillSwitchEngaged as exc:
            self.audit.append("response", id=rid, error="KillSwitchEngaged", detail=f"aborted: {exc}")
            raise
        except httpx.HTTPError as exc:
            if isinstance(exc, httpx.ConnectError | httpx.ConnectTimeout | httpx.PoolTimeout):
                attempt.maybe_delivered = False  # no connection was made
            elapsed = (self._clock() - start) * 1000
            self._note_health(ch, elapsed, True, ctx)
            self.audit.append("response", id=rid, error=type(exc).__name__, detail=str(exc),
                              elapsed_ms=round(elapsed, 1))
            raise TransportError(f"{type(exc).__name__}: {exc}") from exc

        elapsed = (self._clock() - start) * 1000
        self._learn_secrets({k: v for k, v in rheaders.items() if k.lower() == "set-cookie"}, data)
        self._note_health(ch, elapsed, status >= 500, ctx)
        self.audit.append(
            "response", id=rid, status=status, elapsed_ms=round(elapsed, 1), bytes=len(data),
            truncated=truncated,
            headers=redact_headers({k: v for k, v in rheaders.items()
                                    if k.lower() in ("content-type", "location", "set-cookie")}),
            body=redact_text(data.decode("utf-8", errors="replace")),
        )
        attempt.response = GatewayResponse(status, rheaders, data, elapsed, rid, dest.url, truncated)
        return attempt.response

    def _exchange(self, request: httpx.Request, limits: Limits,
                  start: float) -> tuple[int, dict[str, str], bytes, bool]:
        """Send and read the response, bounded in size and total time, and stoppable by the kill switch."""
        resp = self._client.send(request, stream=True)
        try:
            # We ask for identity only. A compressed reply could expand far past the size limit.
            encoding = resp.headers.get("content-encoding", "identity").strip().lower()
            if encoding not in ("", "identity"):
                raise httpx.DecodingError(f"unrequested content encoding {encoding!r}")
            chunks, size = [], 0
            for chunk in resp.iter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size > limits.max_response:
                    break
                if self._clock() - start > limits.timeout_s:
                    raise httpx.ReadTimeout("the whole response took too long")
                self.killswitch.check()
            data = b"".join(chunks)[: limits.max_response]
            return resp.status_code, dict(resp.headers), data, size > limits.max_response
        finally:
            resp.close()

    def _note_health(self, ch: Channel, elapsed_ms: float, error: bool, ctx: dict) -> None:
        verdict, tripped = ch.health.judge(elapsed_ms, error)
        if tripped:
            self.audit.append("backoff", **tripped, id=ctx["id"], channel=ctx["channel"])
        if change := ch.rate.update(verdict):
            self.audit.append("rate_change", **change, id=ctx["id"], channel=ctx["channel"])
