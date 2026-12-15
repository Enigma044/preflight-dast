"""Build-failing guard: agent code must never read the defender's seeds/ (or the target)."""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "preflight"
FORBIDDEN_IMPORTS = {"seeds", "target", "bench", "blind", "demo", "tests"}
_PATH_SEG = re.compile(r"(^|[\\/.])(seeds|blind)([\\/.]|$)", re.IGNORECASE)
# "target" alone is also a channel and a Compose host name, so only paths into these folders count.
_FOLDER = re.compile(r"(^|[\\/])(target|bench)[\\/]", re.IGNORECASE)


def violations(source: str) -> list[str]:
    tree = ast.parse(source)
    docstrings = {
        id(n.body[0].value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Module | ast.FunctionDef | ast.ClassDef | ast.AsyncFunctionDef)
        and n.body
        and isinstance(n.body[0], ast.Expr)
        and isinstance(n.body[0].value, ast.Constant)
    }
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names if a.name.split(".")[0] in FORBIDDEN_IMPORTS]
        elif isinstance(node, ast.ImportFrom):
            if not node.level and (node.module or "").split(".")[0] in FORBIDDEN_IMPORTS:
                found.append(node.module)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) not in docstrings and (_PATH_SEG.search(node.value) or _FOLDER.search(node.value)):
                found.append(f"string {node.value!r}")
    return found


def test_preflight_never_touches_seeds_or_target():
    bad = {
        str(p.relative_to(ROOT)): v
        for p in PKG.rglob("*.py")
        if (v := violations(p.read_text("utf-8")))
    }
    assert not bad, f"agent code references defender-only material: {bad}"


def test_policy_files_never_point_at_ground_truth():
    bad = [str(p.relative_to(ROOT)) for p in [*PKG.rglob("*.yaml"), *PKG.rglob("*.json")]
           if re.search(r"(^|[\s\\/'\"])(seeds|bench|blind)[\\/]", p.read_text("utf-8"), re.IGNORECASE)]
    assert not bad, f"policy files reference defender-only material: {bad}"


def test_checker_catches_violations():
    assert violations("import demo.run_demo")
    assert violations("from bench.score import SEED_MAP")
    assert violations("open('bench/score.py')")
    assert violations("open('../target/bugs.py')")
    assert violations("open('docs/blind/list.md')")
    assert violations("f'{root}/seeds/{name}'")
    assert not violations("channel = 'target'")
    assert violations("import seeds")
    assert violations("from seeds.bugs import X")
    assert violations("from target import app")
    assert violations("p = open('seeds/seeds.yaml')")
    assert violations("Path('..') / 'seeds'")
    assert not violations('"""mentions seeds/ in a docstring"""\nx = 1')
    assert not violations("random_seeds = [1, 2]")
