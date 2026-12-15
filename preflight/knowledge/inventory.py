"""Optional DNS, certificate and service inventory, read from a synthetic fixture file.

Nothing here resolves a name, opens a socket or fetches a certificate: the fixture *is* the inventory.
Every name must sit under a reserved test domain (RFC 2606 / RFC 6761) and every address must be a
loopback or private one, so a fixture can never point the graph at a real organisation's systems.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import date
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from preflight.safety.files import read_file

RESERVED_SUFFIXES = (".test", ".example", ".invalid", ".localhost")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class InventoryError(ValueError):
    """The inventory fixture is unreadable or names something that is not synthetic."""


def synthetic_name(name: str) -> str:
    name = name.lower().rstrip(".")
    labels = name.split(".")
    if name == "localhost" or (name.endswith(RESERVED_SUFFIXES) and all(_LABEL.match(x) for x in labels)):
        return name
    raise ValueError(f"{name!r} is not under a reserved test domain {RESERVED_SUFFIXES}")


def synthetic_address(value: str) -> str:
    addr = ipaddress.ip_address(value)
    if not (addr.is_loopback or addr.is_private) or addr.is_link_local:
        raise ValueError(f"{value!r} is not a loopback or private address")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Service(_Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,40}$")
    owner: str = Field(min_length=1, max_length=60)
    environment: str = Field(pattern=r"^(local|test|staging)$")
    path_prefixes: tuple[str, ...] = Field(min_length=1)

    @field_validator("path_prefixes")
    @classmethod
    def _prefixes(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for p in v:
            if not re.fullmatch(r"/[A-Za-z0-9._~\-/]*", p):
                raise ValueError(f"bad path prefix {p!r}")
        return v


class DnsRecord(_Strict):
    name: str
    type: str = Field(pattern=r"^(A|AAAA|CNAME)$")
    value: str
    service: str

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return synthetic_name(v)

    @model_validator(mode="after")
    def _value(self) -> DnsRecord:
        if self.type == "CNAME":
            synthetic_name(self.value)
        else:
            synthetic_address(self.value)
        return self


class Certificate(_Strict):
    subject: str
    sans: tuple[str, ...] = Field(min_length=1)
    issuer: str = Field(min_length=1, max_length=80)
    not_after: date

    @field_validator("subject")
    @classmethod
    def _subject(cls, v: str) -> str:
        return synthetic_name(v)

    @field_validator("sans")
    @classmethod
    def _sans(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(synthetic_name(x) for x in v)


class ServiceInventory(_Strict):
    services: tuple[Service, ...] = Field(min_length=1)
    dns: tuple[DnsRecord, ...] = ()
    certificates: tuple[Certificate, ...] = ()

    @model_validator(mode="after")
    def _references(self) -> ServiceInventory:
        names = {s.name for s in self.services}
        if len(names) != len(self.services):
            raise ValueError("duplicate service names")
        for rec in self.dns:
            if rec.service not in names:
                raise ValueError(f"dns record {rec.name} names unknown service {rec.service!r}")
        return self

    def service_for(self, path: str) -> Service | None:
        """The service with the longest path prefix that covers ``path``."""
        best: tuple[int, Service] | None = None
        for svc in self.services:
            for prefix in svc.path_prefixes:
                hit = path == prefix or path.startswith(prefix.rstrip("/") + "/") or prefix == "/"
                if hit and (best is None or len(prefix) > best[0]):
                    best = (len(prefix), svc)
        return best[1] if best else None


def load_inventory(path: Path | str) -> ServiceInventory:
    try:
        return ServiceInventory.model_validate(yaml.safe_load(read_file(Path(path))))
    except (OSError, yaml.YAMLError, ValidationError, TypeError, ValueError) as exc:
        raise InventoryError(f"inventory fixture {Path(path).name} is invalid: {exc}") from exc
