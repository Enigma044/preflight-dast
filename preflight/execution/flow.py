"""Normal flows, rebuilt from recorded journeys (HAR).

A check needs a booking in a given state (booked, paid, cancelled ...). Instead of hard-coding the
app's steps, ``Flow`` takes the recorded normal journey, works out which earlier steps the target
step depends on (it uses ids they created, or acts on the same created resource), replays just
those through the gateway with fresh live ids, and hands back the request the check should send.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from preflight.recon.har_parser import Step, created_ids

from .client import ApiClient, Exchange, Inconclusive

MONEY_KEY = re.compile(r"amount|total|price", re.I)  # a response field that carries a price


def _strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


@dataclass
class Run:
    live: dict[int, Exchange] = field(default_factory=dict)  # step index -> live exchange
    ids: dict[str, str] = field(default_factory=dict)  # recorded id -> live id
    tokens: dict[str, str] = field(default_factory=dict)  # session e-mail -> live token
    reused: set[str] = field(default_factory=set)  # sessions whose token came from an earlier login


@dataclass
class Request:
    session: str | None
    token: str | None
    method: str
    path: str
    body: Any
    template: str
    tenant_id: str | None


def _obj(value: Any) -> dict[str, Any]:
    """A JSON object, or an empty one: recordings and responses may hold lists or scalars."""
    return value if isinstance(value, dict) else {}


def _token(ex: Exchange) -> str:
    token = _obj(ex.json()).get("token", "")
    return token if isinstance(token, str) else ""


class Flow:
    def __init__(self, client: ApiClient, steps: list[Step]):
        self.client, self.steps = client, steps
        self.created = created_ids(steps)
        self._refs = [{x for x in _strings([s.body, s.path.split("/")]) if x in self.created}
                      for s in steps]
        self._resp = [set(_strings(s.resp)) & self.created if s.method != "GET" else set()
                      for s in steps]
        # session e-mail -> the live login. One login per account is reused by every setup, instead of
        # one per setup. A Flow lives for one deploy cycle, so a new deploy starts with fresh logins.
        self._sessions: dict[str, Exchange] = {}
        self._issued: dict[str, str] = {}  # every token a setup login got -> session e-mail
        self._login_step: dict[str, int] = {}  # session e-mail -> its recorded login step

    # -- finding steps -------------------------------------------------------------------------
    def find(self, method: str, template: str) -> int:
        for s in self.steps:
            if s.method == method.upper() and s.template == template and 200 <= s.status < 300:
                return s.idx
        raise Inconclusive(f"no recorded {method} {template} in the journeys")

    def _login_for(self, idx: int) -> int | None:
        who = self.steps[idx].session
        for j in range(idx - 1, -1, -1):
            s = self.steps[j]
            if s.session == who and s.path.endswith("/auth/login") and s.status == 200:
                return j
        return None

    def closure(self, target: int) -> list[int]:
        """Earlier steps ``target`` needs: its login, creators of ids it uses, and earlier
        state-changing steps on the same created resource."""
        inc, work = {target}, [target]
        while work:
            i = work.pop()
            new: set[int] = set()
            if self.steps[i].session and (j := self._login_for(i)) is not None:
                new.add(j)
            for ref in self._refs[i]:
                for j in range(i):
                    if ref in self._resp[j] or (self.steps[j].method != "GET" and ref in self._refs[j]):
                        new.add(j)
            for j in new - inc:
                inc.add(j)
                work.append(j)
        return sorted(inc)

    def skippable(self, target: int, step: tuple[str, str]) -> bool:
        """True when ``step`` (method, template) is one of the target's prerequisites and leaving it out
        removes no id that the remaining steps use. Skipping the step that creates the booking would
        send the recorded id instead, which on a live system can name someone else's booking."""
        inc = self.closure(target)
        gone = [i for i in inc if i != target and (self.steps[i].method, self.steps[i].template) == step]
        if not gone:
            return False
        used = set().union(*(self._refs[i] for i in inc if i not in gone))
        return not any(self._resp[i] & used for i in gone)

    # -- running ---------------------------------------------------------------------------------
    def prepare(self, target: int, skip: Iterable[tuple[str, str]] = (), purpose: str = "") -> Run:
        """Replay the target's prerequisites live, except steps named in ``skip``.

        A login step reuses the account's login from an earlier setup in this cycle. If a step then gets
        a 401 with that reused token (the session expired or was ended), the account logs in once more
        and the step is retried once. A 401 to a fresh token is the answer."""
        run, skipped = Run(), set(skip)
        for i in self.closure(target):
            s = self.steps[i]
            if i == target or (s.method, s.template) in skipped:
                continue
            if s.path.endswith("/auth/login"):
                self._login(run, i, purpose)
                continue
            ex = self._send(run, i, purpose)
            if ex.status == 401 and s.session in run.reused and (j := self._login_for(i)) is not None:
                self._login(run, j, purpose, fresh=True)
                ex = self._send(run, i, purpose)
            if not ex.ok:
                raise Inconclusive(f"setup step {s.method} {s.template} returned {ex.status}")
            run.live[i] = ex
            self._learn(run, s.resp, ex.json())
        return run

    def _send(self, run: Run, i: int, purpose: str) -> Exchange:
        s = self.steps[i]
        return self.client.call(
            s.method, self._sub(run, s.path), token=run.tokens.get(s.session or ""),
            json=self._sub(run, s.body), label=f"setup: {s.method} {s.template}",
            actor=s.session or "", purpose=purpose)

    def _login(self, run: Run, i: int, purpose: str, *, fresh: bool = False) -> None:
        s = self.steps[i]
        who = s.session or ""
        ex = None if fresh else self._sessions.get(who)
        if ex is None:
            ex = self.client.call(s.method, self._sub(run, s.path), token=None, json=self._sub(run, s.body),
                                  label=f"setup: {s.method} {s.template}", actor=who, purpose=purpose)
            if not ex.ok:
                self._sessions.pop(who, None)
                raise Inconclusive(f"setup step {s.method} {s.template} returned {ex.status}")
            self._sessions[who] = ex
            self._issued[_token(ex)] = who
            self._login_step[who] = i
            run.reused.discard(who)
        else:
            run.reused.add(who)
        run.live[i] = ex
        self._learn(run, s.resp, ex.json())
        run.tokens[who] = _token(ex)

    def session_of(self, token: str) -> str | None:
        """The session (e-mail) whose setup login issued ``token``, or None for any other token."""
        return self._issued.get(token)

    def renew(self, token: str) -> str:
        """A working token for the session that ``token`` came from: the newer one if a setup already
        logged in again, otherwise one fresh login."""
        who = self._issued[token]
        current = self._sessions.get(who)
        if current is None or _token(current) == token:
            self._login(Run(), self._login_step[who], "renew an expired setup login", fresh=True)
        return _token(self._sessions[who])

    def request_for(self, run: Run, idx: int) -> Request:
        s = self.steps[idx]
        return Request(s.session, run.tokens.get(s.session or ""), s.method, self._sub(run, s.path),
                       self._sub(run, s.body), s.template, s.tenant_id)

    def quote_for(self, run: Run, idx: int, field_name: str) -> float | None:
        """The live price the server quoted: the earlier response field whose recorded value
        equals the recorded request amount."""
        recorded = _obj(self.steps[idx].body).get(field_name)
        for j, ex in run.live.items():
            for key, value in _obj(self.steps[j].resp).items():
                if value == recorded and isinstance(value, (int, float)):
                    live = _obj(ex.json()).get(key)
                    if isinstance(live, (int, float)):
                        return float(live)
        return None

    def parent_quote(self, run: Run, idx: int) -> tuple[str, float] | None:
        """The price the server quoted for the thing step ``idx`` consumes: a money field (amount,
        total or price) in the live response of the earlier step that created an id ``idx`` uses (the
        hold a booking is made from)."""
        for j in sorted(run.live, reverse=True):
            if not self._resp[j] & self._refs[idx]:
                continue
            for key, value in _obj(self.steps[j].resp).items():
                if MONEY_KEY.search(key) and isinstance(value, (int, float)) and not isinstance(value, bool):
                    live = _obj(run.live[j].json()).get(key)
                    if isinstance(live, (int, float)) and not isinstance(live, bool):
                        return key, float(live)
        return None

    # -- id correlation --------------------------------------------------------------------------
    def _learn(self, run: Run, recorded: Any, live: Any) -> None:
        if isinstance(recorded, str) and isinstance(live, str):
            if recorded in self.created and recorded != live:
                run.ids[recorded] = live
        elif isinstance(recorded, dict) and isinstance(live, dict):
            for k, v in recorded.items():
                if k in live:
                    self._learn(run, v, live[k])
        elif isinstance(recorded, list) and isinstance(live, list):
            for a, b in zip(recorded, live, strict=False):
                self._learn(run, a, b)

    def _sub(self, run: Run, obj: Any) -> Any:
        if isinstance(obj, str):
            return "/".join(run.ids.get(seg, seg) for seg in obj.split("/")) if "/" in obj \
                else run.ids.get(obj, obj)
        if isinstance(obj, dict):
            return {k: self._sub(run, v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._sub(run, v) for v in obj]
        return obj
