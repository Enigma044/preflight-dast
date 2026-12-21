"""tools/record_har.py: the optional per-role browser recorder lives outside preflight/, records the local
synthetic target only, and is never needed by Preflight itself."""

import ast
import re
from pathlib import Path

import pytest

from tools import record_har

ROOT = Path(__file__).resolve().parent.parent
CONFIG = """target:
  base_url: {url}
inputs: {{har: j.har, logs_30d: l30.jsonl, logs_90d: l90.jsonl}}
credentials_file: creds.yaml
accounts:
  - {{name: acme_agent, tenant: acme, role: agent}}
"""


@pytest.mark.parametrize("url,ok", [("http://127.0.0.1:8000", True), ("http://localhost:8000", True),
                                    ("http://[::1]:8000", True), ("http://10.20.0.15", False),
                                    ("https://api.waypoint.test", False), ("http://example.com", False)])
def test_only_a_loopback_target_is_recorded(url, ok):
    assert record_har.loopback(url) is ok


def _config(tmp_path, url):
    (tmp_path / "demo").mkdir()
    (tmp_path / "creds.yaml").write_text("accounts:\n  acme_agent: {email: agent@acme.test, "
                                         "password: synthetic-password-1}\n")
    cfg = tmp_path / "demo" / "config.yaml"
    cfg.write_text(CONFIG.format(url=url))
    return cfg


def test_a_non_loopback_config_is_refused_before_any_browser_starts(tmp_path, capsys):
    assert record_har.main(["--config", str(_config(tmp_path, "http://10.20.0.15:8000"))]) == 2
    assert "not a loopback address" in capsys.readouterr().err


def test_without_playwright_it_says_so_and_stops(tmp_path, capsys, monkeypatch):
    import builtins

    real = builtins.__import__

    def no_playwright(name, *a, **kw):
        if name.startswith("playwright"):
            raise ImportError(name)
        return real(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_playwright)
    assert record_har.main(["--config", str(_config(tmp_path, "http://127.0.0.1:8000"))]) == 3
    assert "playwright is not installed" in capsys.readouterr().err


def test_the_journey_is_read_only_apart_from_the_login():
    from target.app import APP_JS

    method = dict(re.findall(r'export const (\w+) = .*?call\("(\w+)"', APP_JS))
    called = set(re.findall(r"api\.(\w+)\(", record_har.JOURNEY))
    assert called and called <= set(method)
    assert {method[f] for f in called - {"login"}} == {"GET"}


def test_preflight_never_imports_the_recorder_or_a_browser():
    for path in (ROOT / "preflight").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import | ast.ImportFrom):
                names = [a.name for a in node.names] + [getattr(node, "module", None) or ""]
                assert not any(n.startswith(("tools", "playwright")) for n in names), path
