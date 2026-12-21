"""Load control and policy-file integrity: limits, token bucket, health backoff, start-up hashes.

Nothing here does network I/O. Each kind of traffic (target, LLM) gets its own ``Channel``.
"""

from __future__ import annotations

import hashlib
import math
import threading
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from . import ceiling
from .errors import PolicyError, RateLimitExceeded


def yaml_map(text: str, name: str) -> dict[str, Any]:
    try:
        raw = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise PolicyError(f"{name} is not valid YAML") from exc
    if not isinstance(raw, dict):
        raise PolicyError(f"{name} must be a mapping")
    return raw


@dataclass(frozen=True)
class Limits:
    rps: float
    burst: int
    max_wait_s: float
    window: int
    min_samples: int
    p90_ms: float
    error_rate: float
    backoff_initial_s: float
    backoff_max_s: float
    backoff_mult: float
    recover_after: int
    timeout_s: float
    max_body: int
    max_response: int
    max_concurrency: int
    max_url: int = 2048
    max_headers: int = 16384
    # The most the adaptive rate may climb to. None, or anything below ``rps``: it never rises above ``rps``.
    max_rps: float | None = None

    def __post_init__(self) -> None:
        if self.max_rps is None or (isinstance(self.max_rps, int | float) and self.max_rps < self.rps):
            object.__setattr__(self, "max_rps", self.rps)
        for name, value in vars(self).items():
            most = ceiling.LIMITS_MAX.get(_CEILING_OF.get(name, name), math.inf)
            if not math.isfinite(value) or value <= 0 or value > most:
                raise PolicyError(f"limits.yaml: {name}={value} must be above 0 and at most {most}")

    @classmethod
    def from_file(cls, path: Path | str) -> Limits:
        return cls.from_raw(yaml_map(Path(path).read_text(encoding="utf-8"), "limits.yaml"))

    @classmethod
    def from_raw(cls, raw: dict[str, Any], where: str = "limits.yaml") -> Limits:
        _check_keys(raw, where)
        try:
            rl, h, rq = raw.get("rate_limit", {}), raw.get("health", {}), raw.get("request", {})
            return cls(
                float(rl.get("requests_per_second", 5)), int(rl.get("burst", 10)),
                float(rl.get("max_wait_seconds", 30)),
                int(h.get("window", 20)), int(h.get("min_samples", 8)),
                float(h.get("p90_latency_ms", 1500)), float(h.get("error_rate", 0.5)),
                float(h.get("backoff_initial_seconds", 1)), float(h.get("backoff_max_seconds", 30)),
                float(h.get("backoff_multiplier", 2)), int(h.get("recover_after_healthy", 5)),
                float(rq.get("timeout_seconds", 10)), int(rq.get("max_body_bytes", 65536)),
                int(rq.get("max_response_bytes", 1048576)), int(rq.get("max_concurrency", 2)),
                int(rq.get("max_url_bytes", 2048)), int(rq.get("max_header_bytes", 16384)),
                float(rl["max_requests_per_second"]) if "max_requests_per_second" in rl else None,
            )
        except (AttributeError, OverflowError, TypeError, ValueError) as exc:
            raise PolicyError(f"limits.yaml is invalid: {exc}") from exc


# A setting with no bound of its own in ceiling.py is held to this one's.
_CEILING_OF = {"max_rps": "rps"}

# Every setting limits.yaml knows. A misspelt one would otherwise be ignored and its default used.
_KEYS = {
    "rate_limit": {"requests_per_second", "max_requests_per_second", "burst", "max_wait_seconds"},
    "health": {"window", "min_samples", "p90_latency_ms", "error_rate", "backoff_initial_seconds",
               "backoff_max_seconds", "backoff_multiplier", "recover_after_healthy"},
    "request": {"timeout_seconds", "max_body_bytes", "max_response_bytes", "max_concurrency", "max_url_bytes",
                "max_header_bytes"},
}


def _check_keys(raw: Any, where: str) -> None:
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be a mapping")
    allowed = set(_KEYS) | ({"llm"} if where == "limits.yaml" else set())
    if unknown := set(raw) - allowed:
        raise PolicyError(f"{where} has unknown settings: {sorted(map(str, unknown))}")
    for section, keys in _KEYS.items():
        value = raw.get(section, {})
        if not isinstance(value, dict):
            raise PolicyError(f"{where}: {section} must be a mapping")
        if unknown := set(value) - keys:
            raise PolicyError(f"{where}: {section} has unknown settings: {sorted(map(str, unknown))}")


class PolicyIntegrity:
    """Policy files as read at start-up; ``changed`` names the first one that differs later.

    Policies are parsed from the very bytes that were hashed, so nothing can be swapped in between.
    """

    def __init__(self, paths: Mapping[str, Path]):
        self._paths = dict(paths)
        self._bytes: dict[str, bytes] = {}
        for name, path in self._paths.items():
            data = self._read(path)
            if data is None:
                raise PolicyError(f"policy file is missing or unreadable: {name}")
            self._bytes[name] = data
        self.hashes = {n: hashlib.sha256(b).hexdigest() for n, b in self._bytes.items()}

    @staticmethod
    def _read(path: Path) -> bytes | None:
        try:
            return path.read_bytes()
        except OSError:
            return None

    def raw(self, name: str) -> dict[str, Any]:
        try:
            return yaml_map(self._bytes[name].decode("utf-8"), name)
        except UnicodeDecodeError as exc:
            raise PolicyError(f"{name} is not valid UTF-8") from exc

    def changed(self) -> str | None:
        for name, path in self._paths.items():
            data = self._read(path)
            if data is None or hashlib.sha256(data).hexdigest() != self.hashes[name]:
                return name
        return None


class TokenBucket:
    def __init__(self, rate: float, burst: int, clock: Callable[[], float]):
        self.rate, self.burst, self._clock = rate, float(burst), clock
        self._tokens, self._last = float(burst), clock()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
        self._last = now

    def set_rate(self, rate: float) -> None:
        """Change the rate from now on; tokens earned so far were earned at the old rate."""
        with self._lock:
            self._refill()
            self.rate = rate

    def available(self) -> float:
        """Tokens in the bucket now (negative while reserved tokens are still being waited for)."""
        with self._lock:
            self._refill()
            return self._tokens

    def reserve(self, max_wait: float) -> float:
        """Take a token; return seconds to wait first. Raise if that exceeds ``max_wait``."""
        with self._lock:
            self._refill()
            wait = 0.0 if self._tokens >= 1 else (1 - self._tokens) / self.rate
            if wait > max_wait:
                raise RateLimitExceeded(f"would need to wait {wait:.1f}s (max {max_wait:.0f}s)")
            self._tokens -= 1
            return wait


class HealthMonitor:
    """Backs off, exponentially, when the target looks strained (p90 latency or 5xx rate)."""

    def __init__(self, cfg: Limits, clock: Callable[[], float]):
        self.cfg, self._clock = cfg, clock
        self._samples: deque[tuple[float, bool]] = deque(maxlen=cfg.window)
        self._delay, self._until, self._streak = cfg.backoff_initial_s, 0.0, 0
        self._judged = False  # enough samples to judge the window
        self._lock = threading.Lock()

    def record(self, latency_ms: float, error: bool) -> dict[str, float] | None:
        """Note one response. Returns what tripped the backoff, or None."""
        return self.judge(latency_ms, error)[1]

    def judge(self, latency_ms: float, error: bool) -> tuple[str | None, dict[str, float] | None]:
        """Note one response and judge the window: ("strained", what tripped), ("healthy", None), or
        (None, None) while there are too few samples to tell."""
        with self._lock:
            tripped = self._record(latency_ms, error)
            if tripped:
                return "strained", tripped
            return ("healthy" if self._judged else None), None

    def _record(self, latency_ms: float, error: bool) -> dict[str, float] | None:
        self._samples.append((latency_ms, error))
        self._judged = len(self._samples) >= self.cfg.min_samples
        if not self._judged:
            return None
        lat = sorted(s[0] for s in self._samples)
        p90 = lat[max(0, math.ceil(0.9 * len(lat)) - 1)]
        err = sum(1 for s in self._samples if s[1]) / len(self._samples)
        if p90 > self.cfg.p90_ms or err > self.cfg.error_rate:
            wait = self._delay
            self._until = self._clock() + wait
            self._delay = min(self._delay * self.cfg.backoff_mult, self.cfg.backoff_max_s)
            self._streak = 0
            self._samples.clear()  # judge recovery on fresh samples, not the ones that tripped it
            return {"p90_ms": p90, "error_rate": err, "wait_s": wait}
        self._streak += 1
        if self._streak >= self.cfg.recover_after:
            self._delay = self.cfg.backoff_initial_s
        return None

    def remaining(self) -> float:
        return max(0.0, self._until - self._clock())


RATE_STEP = 1.0  # requests a second added each time a whole health window was healthy


class AdaptiveRate:
    """Additive increase, multiplicative decrease of a channel's request rate.

    It starts at ``requests_per_second``. Each time ``window`` responses in a row were judged healthy since
    the last change (p90 latency and 5xx rate under the health thresholds), it adds ``RATE_STEP``, up to
    ``max_requests_per_second``. When the health monitor trips it halves the rate at once, down to a floor of
    one request a second (or the start rate, if lower). The health backoff wait still applies on top. Every
    change is returned to the caller, which audits it."""

    def __init__(self, bucket: TokenBucket, limits: Limits):
        self.bucket, self.start, self.most = bucket, limits.rps, float(limits.max_rps or limits.rps)
        self.floor = min(1.0, limits.rps)
        self.every = limits.window
        self._healthy = 0
        self._lock = threading.Lock()

    @property
    def current(self) -> float:
        return self.bucket.rate

    def update(self, verdict: str | None) -> dict[str, Any] | None:
        """Apply one health verdict. Returns {from, to, reason} when the rate changed, else None."""
        with self._lock:
            old = self.bucket.rate
            if verdict == "strained":
                new, reason = max(self.floor, old / 2), "strained: halved"
            elif verdict == "healthy":
                self._healthy += 1
                if self._healthy < self.every or old >= self.most:
                    return None
                new, reason = min(self.most, old + RATE_STEP), f"{self.every} healthy responses: raised"
            else:
                return None
            self._healthy = 0
            if new == old:
                return None
            self.bucket.set_rate(new)
            return {"from": round(old, 3), "to": round(new, 3), "reason": reason,
                    "start": self.start, "max": self.most, "floor": self.floor}


class Channel:
    """Limits, rate bucket, health state, adaptive rate and concurrency slots of one kind of traffic."""

    def __init__(self, limits: Limits, clock: Callable[[], float]):
        self.limits = limits
        self.bucket = TokenBucket(limits.rps, limits.burst, clock)
        self.health = HealthMonitor(limits, clock)
        self.rate = AdaptiveRate(self.bucket, limits)
        self.slots = threading.BoundedSemaphore(limits.max_concurrency)
