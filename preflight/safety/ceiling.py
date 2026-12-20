"""The hard ceiling: the most the gateway can ever be allowed to reach.

``scope.yaml`` and ``limits.yaml`` choose a subset of what is listed here. A value outside the ceiling
stops the gateway from starting, and every request is checked against the ceiling again, so a widened
``Scope`` object is refused as well. This is code and not YAML on purpose: widening it needs a reviewed
change here and in ``tests/test_ceiling.py``, which pins the values.

Never add a real host. The control room (port 8001) is left out deliberately: the agent must not be
able to call the page where a human approves its requests.
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import Final, NamedTuple


class Ceiling(NamedTuple):
    """An immutable set of reachable destinations."""

    schemes: frozenset[str]
    hosts: frozenset[str]
    ports: frozenset[int]
    methods: frozenset[str]
    paths: frozenset[str] | None = None  # None: any path


LOOPBACK_HOSTS: Final = frozenset({"127.0.0.1", "localhost"})
DOCKER_HOSTS: Final = frozenset({"target"})  # the synthetic target's Compose service name
TEST_PORTS: Final = range(18000, 18100)  # test suites start throwaway targets here

TARGET: Final = Ceiling(
    schemes=frozenset({"http"}),
    hosts=LOOPBACK_HOSTS | DOCKER_HOSTS,
    ports=frozenset({8000, *TEST_PORTS}),
    methods=frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}),
)

LLM: Final = Ceiling(
    schemes=frozenset({"https"}),
    hosts=frozenset({"api.anthropic.com"}),
    ports=frozenset({443}),
    methods=frozenset({"POST"}),
    paths=frozenset({"/v1/messages"}),
)

# Refused on the target with any method, even with a human approval: the agent never changes the build
# and never resets the test fixtures (only the test harness and demo runner may).
FORBIDDEN_TARGET_PATHS: Final = (
    re.compile(r"^/_deploy(/|$)", re.IGNORECASE),
    re.compile(r"^/_fixtures(/|$)", re.IGNORECASE),
)

# Largest value limits.yaml and reserved_actions.yaml may ask for.
LIMITS_MAX: Final = MappingProxyType({
    "rps": 500, "burst": 500, "max_wait_s": 120, "backoff_max_s": 300, "timeout_s": 120,
    "max_url": 8192, "max_headers": 65536, "max_body": 1_048_576, "max_response": 8_388_608,
    "max_concurrency": 8, "approval_ttl_s": 3600,
})

# A plan approval (one human decision for the reserved requests of one check plan) never lives longer and
# never covers more requests than this, whatever reserved_actions.yaml or the requesting code asks for.
PLAN_APPROVAL_MAX_TTL_S: Final = 900
PLAN_APPROVAL_MAX_BUDGET: Final = 12
