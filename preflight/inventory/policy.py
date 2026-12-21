"""Strict loader for ``inventory.yaml``: label thresholds, log-window rules and discovery budgets.

Unknown keys are refused, so a typo cannot quietly loosen the rule that a zombie needs complete logs, and
the probe budget has a hard upper bound here.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from preflight.safety.files import read_file

POLICY_PATH = Path(__file__).with_name("inventory.yaml")


class InventoryPolicyError(ValueError):
    """inventory.yaml is missing, malformed or asks for something not allowed."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Labels(_Strict):
    active_days: int = Field(ge=1, le=90)
    new_within_days: int = Field(ge=0, le=90)


class WindowRules(_Strict):
    min_day_coverage: float = Field(ge=0.5, le=1)
    max_gap_days: int = Field(ge=0, le=14)
    require_full_sampling: bool
    max_bad_row_rate: float = Field(ge=0, le=0.2)


class Probe(_Strict):
    max_candidates: int = Field(ge=0, le=200)
    max_requests: int = Field(ge=0, le=100)
    versions: tuple[str, ...] = Field(max_length=10)
    prefixes: tuple[str, ...] = Field(max_length=20)

    @field_validator("versions", "prefixes")
    @classmethod
    def _segments(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if bad := [s for s in v if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,20}", s)]:
            raise ValueError(f"not a path segment: {bad}")
        return v


class Archive(_Strict):
    max_bundles: int = Field(ge=0, le=10)


class InventoryPolicy(_Strict):
    labels: Labels
    window: WindowRules
    probe: Probe
    archive: Archive
    exclude_paths: tuple[str, ...]

    @field_validator("exclude_paths")
    @classmethod
    def _regexes(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for p in v:
            re.compile(p)
        return v

    def excluded(self, path: str) -> bool:
        return any(re.search(p, path) for p in self.exclude_paths)


def load_inventory_policy(path: Path | str = POLICY_PATH) -> InventoryPolicy:
    try:
        return InventoryPolicy.model_validate(yaml.safe_load(read_file(Path(path))))
    except (OSError, yaml.YAMLError, ValidationError, TypeError, re.error) as exc:
        raise InventoryPolicyError(f"{Path(path).name} is invalid: {exc}") from exc
