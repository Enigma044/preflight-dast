"""Build-failing guard: only preflight/safety/gateway.py may do network I/O."""

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "preflight"
GATEWAY = PKG / "safety" / "gateway.py"

BANNED_MODULES = {
    "requests", "httpx", "urllib", "urllib3", "aiohttp", "socket", "http.client",
    "ftplib", "smtplib", "telnetlib", "websockets", "subprocess", "ctypes",
    "httpcore", "h11", "h2", "httplib2", "http.server", "http.cookiejar", "socketserver", "ssl", "poplib",
    "imaplib", "nntplib", "xmlrpc", "webbrowser", "pycurl", "paramiko", "dns", "grpc", "pty", "runpy",
    "multiprocessing", "anthropic", "openai", "boto3",
    "playwright", "selenium", "pyppeteer",  # a browser opens its own connections (tools/record_har.py)
}
BANNED_CALLS = {"os.system", "os.popen", "asyncio.open_connection", "asyncio.start_server"}
# Functions that start a process or open a connection, however they were imported or looked up.
BANNED_NAMES = re.compile(
    r"^(system|popen|startfile|fork|forkpty|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|"
    r"create_subprocess_(exec|shell)|subprocess_(exec|shell)|open_connection|open_unix_connection|"
    r"create_connection|create_datagram_endpoint|getaddrinfo)$")
BANNED_BUILTINS = {"eval", "exec", "compile"}
DYNAMIC_IMPORTERS = {"__import__", "importlib.import_module", "import_module"}


def _banned(name: str) -> bool:
    return any(name == m or name.startswith(m + ".") for m in BANNED_MODULES)


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


def scan_source(source: str) -> list[str]:
    """Return a list of egress violations found in ``source``."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [f"import {a.name}" for a in node.names if _banned(a.name)]
        elif isinstance(node, ast.ImportFrom):
            mod = "" if node.level else node.module or ""  # a relative import is our own code
            found += [f"import of {a.name}" for a in node.names if mod and BANNED_NAMES.match(a.name)]
            if _banned(mod) or any(_banned(f"{mod}.{a.name}") for a in node.names):
                found.append(f"from {mod} import ...")
        elif isinstance(node, ast.Call):
            fn = _dotted(node.func)
            if fn in BANNED_CALLS:
                found.append(f"call {fn}")
            if fn in DYNAMIC_IMPORTERS:  # dynamic imports hide the target, so forbid them
                found.append(f"dynamic import via {fn}")
            if fn in BANNED_BUILTINS:
                found.append(f"call {fn}")
            if fn == "getattr" and len(node.args) > 1:
                name = node.args[1]
                if not isinstance(name, ast.Constant) or BANNED_NAMES.match(str(name.value)):
                    found.append("getattr with a computed or banned name")
        elif isinstance(node, ast.Attribute) and BANNED_NAMES.match(node.attr):
            found.append(f"use of {_dotted(node)}")
    return found


def _agent_files():
    return [p for p in PKG.rglob("*.py") if p != GATEWAY]


def test_no_network_imports_outside_gateway():
    offenders = {
        str(p.relative_to(ROOT)): v
        for p in _agent_files()
        if (v := scan_source(p.read_text("utf-8")))
    }
    assert not offenders, f"egress outside gateway.py: {offenders}"


def test_gateway_is_the_egress_point():
    assert GATEWAY.exists()
    assert "import httpx" in GATEWAY.read_text("utf-8")


def test_gateway_does_not_shell_out():
    assert not [v for v in scan_source(GATEWAY.read_text("utf-8")) if "subprocess" in v]


def test_gateway_uses_only_the_network_libraries_it_needs():
    allowed = {"import httpx", "import socket", "from urllib.parse import ...",
               "from http.cookiejar import ...",  # only to refuse cookies
               "use of socket.getaddrinfo"}  # the checked DNS lookup
    assert set(scan_source(GATEWAY.read_text("utf-8"))) <= allowed


def test_gateway_sends_from_exactly_one_place():
    tree = ast.parse(GATEWAY.read_text("utf-8"))
    uses = [(fn.name, _dotted(c.func)) for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
            for c in ast.walk(fn) if isinstance(c, ast.Call)]
    assert [fn for fn, call in uses if call == "self._client.send"] == ["_exchange"]
    assert [fn for fn, call in uses if call == "self._exchange"] == ["_transmit"]
    assert [fn for fn, call in uses if call == "self._transmit"] == ["send"]
    assert [fn for fn, call in uses if call.startswith("self._client.")
            and call.split(".")[-1] not in ("send", "build_request", "close")] == []


def private_gateway_use(source: str) -> list[str]:
    """Reaching around ``send``: the raw client, the send internals, or rewriting the policy in memory."""
    inner = {"_client", "_transmit", "_exchange", "_spent", "_integrity", "_channels"}
    policy = {"scope", "limits", "reserved", "killswitch", "approvals", "TARGET", "LLM", "LIMITS_MAX",
              "FORBIDDEN_TARGET_PATHS"}
    found = []
    for n in ast.walk(ast.parse(source)):
        if not isinstance(n, ast.Attribute):
            continue
        if n.attr in inner:
            found.append(f"use of {n.attr}")
        if n.attr in policy and isinstance(n.ctx, ast.Store) and _dotted(n.value) != "self":
            found.append(f"assignment to {n.attr}")
    return found


def test_agent_code_does_not_reach_around_send():
    offenders = {str(p.relative_to(ROOT)): v for p in _agent_files()
                 if (v := private_gateway_use(p.read_text("utf-8")))}
    assert not offenders, offenders
    assert private_gateway_use("gw._client.get('http://x')")
    assert private_gateway_use("gw.scope = Wider()")
    assert private_gateway_use("ceiling.TARGET = anything")
    assert not private_gateway_use("gw.send('GET', url)")


@pytest.mark.parametrize(
    "src",
    [
        "import requests",
        "import httpx as h",
        "from urllib.request import urlopen",
        "from urllib import parse",
        "import socket",
        "import urllib3",
        "from http import client",
        "from http.client import HTTPConnection",
        "import subprocess",
        "import os\nos.system('curl x')",
        "__import__('socket')",
        "import importlib\nimportlib.import_module('requests')",
        "import httpcore",
        "import anthropic",
        "from openai import OpenAI",
        "import ssl",
        "import xmlrpc.client",
        "from os import system",
        "from os import popen as p",
        "import os\nos.execvp('curl', ['curl'])",
        "import os\nos.posix_spawn('/bin/sh', [], {})",
        "import os\nrun = os.system",
        "import os\ngetattr(os, 'system')('curl x')",
        "import os\ngetattr(os, 'sys' + 'tem')('curl x')",
        "import asyncio\nasyncio.create_subprocess_exec('curl')",
        "loop.create_connection(None, 'evil.example', 80)",
        "exec('import socket')",
        "eval('1')",
    ],
)
def test_scanner_catches_violations(src):
    assert scan_source(src), src


@pytest.mark.parametrize("src", ["import json\nimport pathlib", "from dataclasses import dataclass",
                                 "from .anthropic import AnthropicLLM", "getattr(x, 'name', '')"])
def test_scanner_allows_clean_code(src):
    assert scan_source(src) == []
