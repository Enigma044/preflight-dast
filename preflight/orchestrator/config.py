"""Run configuration (YAML). Paths are resolved relative to the repo root (config's parent dir).

The config names the test accounts (name, tenant, role) and never holds a credential: their e-mail and
password come from ``preflight.safety.vault`` (environment variables or the git-ignored
``credentials_file``) and live in memory only."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from preflight.execution.oracle import Account
from preflight.safety.vault import Persona, VaultError, load_credentials, load_personas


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
    personas: list[Persona] = field(default_factory=list)  # identity-test accounts (credentials file only)
    approval_wait_s: float = 300.0
    confirm_wait_s: float = 300.0
    poll_s: float = 1.0
    monitor_timeout_s: float = 0.0  # stop when no deploy comes for this long; 0 = keep watching
    post_fix_sweep: bool = True
    plan_approvals: bool = False  # one human decision per check plan instead of one per reserved request
    routes: Path | None = None  # optional router dump the deploy publishes
    service_inventory: Path | None = None  # optional synthetic DNS / certificate / service fixture
    error_log: Path | None = None  # optional application error log (JSON lines: ts, method, path, status)
    # Issue 8, API inventory (all optional, all synthetic fixtures)
    log_export: Path | None = None  # what the access-log export covers: window, sampling, paths
    documented_spec: Path | None = None  # an OpenAPI document given as input: the "documented" source
    gateway_routes: Path | None = None  # gateway / load-balancer route config
    host_history: Path | None = None  # DNS and certificate history snapshots
    archive: Path | None = None  # public-archive capture list, exported offline
    past_findings: Path | None = None  # earlier findings (synthetic): a repeat is a regression or known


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
    log_export: str | None = None
    documented_spec: str | None = None
    gateway_routes: str | None = None
    host_history: str | None = None
    archive: str | None = None
    past_findings: str | None = None


class _Account(_Strict):  # no email or password here: they come from the vault
    name: str
    tenant: str
    role: str


class _File(_Strict):
    target: _Target
    inputs: _Inputs
    accounts: list[_Account] = Field(min_length=1)
    credentials_file: str | None = None  # git-ignored YAML; without it, environment variables only
    out_dir: str = "out"
    recordings_dir: str = "demo/recordings"
    approval_wait_seconds: float = Field(300, gt=0)
    confirm_wait_seconds: float = Field(300, gt=0)
    poll_seconds: float = Field(1, gt=0)
    monitor_timeout_seconds: float = Field(0, ge=0)  # 0: watch until stopped
    post_fix_sweep: bool = True
    plan_approvals: bool = False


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

    if len({a.name for a in f.accounts}) != len(f.accounts):
        raise ConfigError(f"{p}: accounts: every account needs a different name")
    try:
        creds = load_credentials([a.name for a in f.accounts],
                                 rel(f.credentials_file) if f.credentials_file else None)
        personas = load_personas(rel(f.credentials_file) if f.credentials_file else None)
    except VaultError as exc:
        raise ConfigError(f"{p}: accounts: {exc}") from None

    return Config(
        root=root, base_url=f.target.base_url, har=rel(f.inputs.har),
        logs_30d=rel(f.inputs.logs_30d), logs_90d=rel(f.inputs.logs_90d),
        accounts=[Account(a.name, a.tenant, a.role, creds[a.name].email, creds[a.name].password)
                  for a in f.accounts], out_dir=rel(f.out_dir), personas=personas,
        recordings_dir=rel(f.recordings_dir),
        approval_wait_s=f.approval_wait_seconds, confirm_wait_s=f.confirm_wait_seconds,
        poll_s=f.poll_seconds, monitor_timeout_s=f.monitor_timeout_seconds,
        post_fix_sweep=f.post_fix_sweep, plan_approvals=f.plan_approvals,
        routes=rel(f.inputs.routes) if f.inputs.routes else None,
        service_inventory=rel(f.inputs.service_inventory) if f.inputs.service_inventory else None,
        error_log=rel(f.inputs.error_log) if f.inputs.error_log else None,
        **{k: rel(v) for k, v in f.inputs.model_dump().items()
           if k in ("log_export", "documented_spec", "gateway_routes", "host_history", "archive",
                    "past_findings") and v},
    )
