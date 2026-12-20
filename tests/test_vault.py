"""Test-account credentials come from the environment or a git-ignored file, never the committed config."""

import os
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from preflight.orchestrator.config import ConfigError, load_config
from preflight.safety import redaction
from preflight.safety.vault import VaultError, env_names, load_credentials

ROOT = Path(__file__).resolve().parent.parent
NAMES = ["acme_admin", "beta_agent"]
FILE = {"accounts": {"acme_admin": {"email": "admin@acme.test", "password": "File-Pass-0001"},
                     "beta_agent": {"email": "agent@beta.test", "password": "File-Pass-0002"}}}


def _file(tmp_path, data=FILE):
    p = tmp_path / "creds.yaml"
    p.write_text(yaml.safe_dump(data) if not isinstance(data, str) else data, encoding="utf-8")
    return p


def test_credentials_load_from_the_file_and_are_registered_with_the_redactor(tmp_path):
    creds = load_credentials(NAMES, _file(tmp_path), env={})
    assert creds["acme_admin"].email == "admin@acme.test" and creds["beta_agent"].password == "File-Pass-0002"
    assert redaction.scrub("login with File-Pass-0001 failed") == "login with [REDACTED] failed"
    assert "File-Pass" not in repr(creds) and "File-Pass" not in str(creds["acme_admin"])


def test_environment_variables_override_the_file(tmp_path):
    email_var, password_var = env_names("acme_admin")
    assert (email_var, password_var) == ("PREFLIGHT_ACME_ADMIN_EMAIL", "PREFLIGHT_ACME_ADMIN_PASSWORD")
    creds = load_credentials(NAMES, _file(tmp_path), env={password_var: "Env-Pass-00001"})
    assert creds["acme_admin"].password == "Env-Pass-00001" and creds["acme_admin"].email == "admin@acme.test"


def test_environment_alone_is_enough(tmp_path):
    env = {v: f"value-{i}@x.test" if v.endswith("EMAIL") else f"Env-Pass-{i:05d}"
           for i, n in enumerate(NAMES) for v in env_names(n)}
    creds = load_credentials(NAMES, tmp_path / "absent.yaml", env=env)
    assert {c.password for c in creds.values()} == {"Env-Pass-00000", "Env-Pass-00001"}


def test_a_missing_credential_fails_clearly_naming_every_gap(tmp_path):
    data = {"accounts": {"acme_admin": {"email": "admin@acme.test"}}}
    with pytest.raises(VaultError) as err:
        load_credentials(NAMES, _file(tmp_path, data), env={})
    msg = str(err.value)
    assert "acme_admin" in msg and "beta_agent" in msg and "PREFLIGHT_ACME_ADMIN_PASSWORD" in msg
    assert "python -m target.gen_data" in msg


def test_no_file_and_no_environment_fails_clearly(tmp_path):
    with pytest.raises(VaultError, match="acme_admin"):
        load_credentials(NAMES, tmp_path / "absent.yaml", env={})


@pytest.mark.parametrize("bad", [
    "accounts: [acme_admin]\n", "- a\n", "accounts:\n  acme_admin: {email: a@b.test, password: 12345678}\n",
    "accounts: {acme_admin: {email: a@b.test, password: Pass-0001234, role: admin}}\n", "{not yaml: [\n",
])
def test_a_malformed_file_fails_clearly(tmp_path, bad):
    with pytest.raises(VaultError, match="creds.yaml"):
        load_credentials(["acme_admin"], _file(tmp_path, bad), env={})


def test_a_password_too_short_to_mask_is_refused(tmp_path):
    data = {"accounts": {"acme_admin": {"email": "admin@acme.test", "password": "short"}}}
    with pytest.raises(VaultError, match="too short"):
        load_credentials(["acme_admin"], _file(tmp_path, data), env={})


# -- the run config ----------------------------------------------------------------------------------
def test_the_committed_config_holds_no_email_or_password():
    raw = yaml.safe_load((ROOT / "demo" / "config.yaml").read_text(encoding="utf-8"))
    assert all(set(a) == {"name", "tenant", "role"} for a in raw["accounts"])
    text = (ROOT / "demo" / "config.yaml").read_text(encoding="utf-8")
    assert "Test-Pass" not in text and "@acme.test" not in text and "password:" not in text


def test_the_secrets_file_is_git_ignored_and_not_tracked():
    for path in ("target/data/test_accounts.yaml",):
        assert subprocess.run(["git", "check-ignore", "-q", path], cwd=ROOT).returncode == 0
        tracked = subprocess.run(["git", "ls-files", "--error-unmatch", path], cwd=ROOT, capture_output=True)
        assert tracked.returncode != 0


def test_load_config_fills_accounts_from_the_vault(tmp_path, monkeypatch):
    creds = _file(tmp_path)
    cfg_path = tmp_path / "demo" / "config.yaml"
    cfg_path.parent.mkdir()
    raw = yaml.safe_load((ROOT / "demo" / "config.yaml").read_text(encoding="utf-8"))
    raw["accounts"] = [{"name": "acme_admin", "tenant": "acme", "role": "admin"},
                       {"name": "beta_agent", "tenant": "beta", "role": "agent"}]
    raw["credentials_file"] = str(creds)
    cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    cfg = load_config(cfg_path)
    assert [(a.name, a.email, a.password) for a in cfg.accounts] == [
        ("acme_admin", "admin@acme.test", "File-Pass-0001"),
        ("beta_agent", "agent@beta.test", "File-Pass-0002")]
    assert "File-Pass" not in repr(cfg)

    raw["accounts"].append({"name": "beta_sub", "tenant": "beta", "role": "sub_agent"})
    cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ConfigError, match="beta_sub") as err:
        load_config(cfg_path)
    assert str(cfg_path) in str(err.value)


def test_a_password_in_the_config_is_refused(tmp_path):
    cfg_path = tmp_path / "demo" / "config.yaml"
    cfg_path.parent.mkdir()
    raw = yaml.safe_load((ROOT / "demo" / "config.yaml").read_text(encoding="utf-8"))
    raw["accounts"][0]["password"] = "Test-Pass-1!"
    cfg_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ConfigError, match=r"accounts\.0\.password"):
        load_config(cfg_path)


# -- provisioning for `make demo` and CI ------------------------------------------------------------
def test_gen_data_provisions_the_synthetic_accounts_privately(tmp_path, monkeypatch):
    from target import gen_data
    from target.store import PASSWORD

    monkeypatch.setattr(gen_data, "OUT", tmp_path)
    path = gen_data.write_test_accounts()
    data = yaml.safe_load(path.read_text(encoding="utf-8"))["accounts"]
    raw = yaml.safe_load((ROOT / "demo" / "config.yaml").read_text(encoding="utf-8"))
    assert set(data) == {a["name"] for a in raw["accounts"]}
    assert data["acme_admin"] == {"email": "admin@acme.test", "password": PASSWORD}
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    creds = load_credentials(sorted(data), path, env={})
    assert creds["beta_sub"].email == "sub@beta.test"


def test_a_missing_credential_stops_the_cli_with_one_clear_line(tmp_path):
    import sys

    cfg_path = tmp_path / "demo" / "config.yaml"
    cfg_path.parent.mkdir()
    cfg_path.write_text((ROOT / "demo" / "config.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PREFLIGHT_")}
    r = subprocess.run([sys.executable, "-m", "preflight.orchestrator", "--config", str(cfg_path)], cwd=ROOT,
                       capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == 2 and "Traceback" not in r.stderr
    assert "no credentials for: acme_admin" in r.stderr and "python -m target.gen_data" in r.stderr
