"""Test-account credentials: read once at start-up, kept in memory only, registered with the redactor.

The run config names the accounts (name, tenant, role). Their login e-mail and password come from, in order:

1. environment variables ``PREFLIGHT_<NAME>_EMAIL`` and ``PREFLIGHT_<NAME>_PASSWORD`` (``acme_admin`` ->
   ``PREFLIGHT_ACME_ADMIN_PASSWORD``), so CI can inject them as masked secrets;
2. a git-ignored YAML file (``credentials_file`` in the config)::

       accounts:
         acme_admin: {email: admin@acme.test, password: "..."}

For the local synthetic target, ``python -m target.gen_data`` (which ``make demo`` runs) writes that file
with the target's own synthetic accounts, so a fresh clone and CI need no manual step. Nothing here writes
a credential anywhere: every password is passed to ``redaction.learn`` before it is returned, so it is
masked wherever it might later appear. A missing or malformed credential stops the run with one message
that names every gap and how to fill it.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .redaction import MIN_SECRET_LEN, learn

PROVISION_HINT = "python -m target.gen_data"


class VaultError(ValueError):
    """A credential is missing or the credentials file cannot be used."""


@dataclass(frozen=True)
class Credential:
    email: str
    password: str = field(repr=False)

    def __str__(self) -> str:
        return f"Credential({self.email})"


def env_names(account: str) -> tuple[str, str]:
    """The environment variables that hold one account's e-mail and password."""
    stem = "PREFLIGHT_" + re.sub(r"[^A-Za-z0-9]", "_", account).upper()
    return f"{stem}_EMAIL", f"{stem}_PASSWORD"


def _read_file(path: Path | None) -> dict[str, dict[str, str]]:
    if path is None or not path.exists():
        return {}
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VaultError(f"{path}: cannot read the credentials file: {type(exc).__name__}") from None
    accounts = raw.get("accounts") if isinstance(raw, dict) else None
    if not isinstance(accounts, dict):
        raise VaultError(f"{path}: expected 'accounts:' mapping each account name to its email and password")
    for name, entry in accounts.items():
        if (not isinstance(entry, dict) or set(entry) - {"email", "password"}
                or not all(isinstance(v, str) for v in entry.values())):
            raise VaultError(f"{path}: account {name!r} must have only 'email' and 'password', both strings")
    return accounts


def load_credentials(names: Iterable[str], path: Path | None,
                     env: Mapping[str, str] | None = None) -> dict[str, Credential]:
    """Return a credential for every name, or raise VaultError naming each one that is missing."""
    env = os.environ if env is None else env
    stored = _read_file(path)
    found: dict[str, Credential] = {}
    missing: list[str] = []
    short: list[str] = []
    for name in names:
        email_var, password_var = env_names(name)
        entry = stored.get(name, {})
        email = env.get(email_var) or entry.get("email")
        password = env.get(password_var) or entry.get("password")
        if not email or not password:
            missing.append(f"{name} (set {email_var} and {password_var}, or add it to the file)")
        elif len(password) < MIN_SECRET_LEN:
            short.append(name)
        else:
            found[name] = Credential(email, password)
    if missing:
        raise VaultError(f"no credentials for: {'; '.join(missing)}. Credentials file: {path}. For the local "
                         f"synthetic target, `{PROVISION_HINT}` writes it")
    if short:
        raise VaultError(f"password too short to be masked in logs (under {MIN_SECRET_LEN} characters): "
                         f"{', '.join(short)}")
    learn(*(c.password for c in found.values()))
    return found
