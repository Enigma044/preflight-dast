"""Run configuration (YAML). Paths are resolved relative to the repo root (config's parent dir)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from preflight.execution.oracle import Account


class ConfigError(ValueError):
    """The run config cannot be read or does not match the schema. The message names the file and fields."""


@dataclass
class Config:
    root: Path
    base_url: str
    har: Path
    logs_30d: Path
    logs_90d: Path
    accounts: list[Account]
    out_dir: Path
    recordings_dir: Path
    approval_wait_s: float = 300.0
    confirm_wait_s: float = 300.0
    poll_s: float = 1.0
    monitor_timeout_s: float = 0.0  # stop when no deploy comes for this long; 0 = keep watching
    post_fix_sweep: bool = True
    routes: Path | None = None  # optional router dump the deploy publishes
    service_inventory: Path | None = None  # optional synthetic DNS / certificate / service fixture
    error_log: Path | None = None  # optional application error log (JSON lines: ts, method, path, status)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a misspelt key is an error, not a silently used default


class _Target(_Strict):
    base_url: str


class _Inputs(_Strict):
    har: str
    logs_30d: str
    logs_90d: str
    routes: str | None = None
    service_inventory: str | None = None
    error_log: str | None = None


class _Account(_Strict):
    name: str
    tenant: str
    role: str
    email: str
    password: str


class _File(_Strict):
    target: _Target
    inputs: _Inputs
    accounts: list[_Account] = Field(min_length=1)
    out_dir: str = "out"
    recordings_dir: str = "demo/recordings"
    approval_wait_seconds: float = Field(300, gt=0)
    confirm_wait_seconds: float = Field(300, gt=0)
    poll_seconds: float = Field(1, gt=0)
    monitor_timeout_seconds: float = Field(0, ge=0)  # 0: watch until stopped
    post_fix_sweep: bool = True


def load_config(path: Path | str) -> Config:
    p = Path(path).resolve()
    root = p.parent.parent
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{p}: cannot read the config: {exc}") from exc
    if raw is None:
        raise ConfigError(f"{p}: the config is empty")
    try:
        f = _File.model_validate(raw)
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'config'}: {e['msg']}" for e in exc.errors())
        raise ConfigError(f"{p}: {problems}") from None

    def rel(x: str) -> Path:
        return (root / x).resolve()

    return Config(
        root=root, base_url=f.target.base_url, har=rel(f.inputs.har),
        logs_30d=rel(f.inputs.logs_30d), logs_90d=rel(f.inputs.logs_90d),
        accounts=[Account(**a.model_dump()) for a in f.accounts], out_dir=rel(f.out_dir),
        recordings_dir=rel(f.recordings_dir),
        approval_wait_s=f.approval_wait_seconds, confirm_wait_s=f.confirm_wait_seconds,
        poll_s=f.poll_seconds, monitor_timeout_s=f.monitor_timeout_seconds,
        post_fix_sweep=f.post_fix_sweep,
        routes=rel(f.inputs.routes) if f.inputs.routes else None,
        service_inventory=rel(f.inputs.service_inventory) if f.inputs.service_inventory else None,
        error_log=rel(f.inputs.error_log) if f.inputs.error_log else None,
    )
