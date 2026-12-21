"""Render a ticket's recorded steps (``preflight.execution.repro``) as a ``repro.sh`` a developer can run.

The script rebuilds the prior state the way the check did (book -> pay -> ...), captures each id from the
response that returned it, then sends the violating request, and compares every HTTP status with the one
recorded. Credentials are placeholders the developer fills in (``TOKEN_<ACTOR>``, ``SECRET_*``): none is
ever written into the script. Every value is shell-quoted; only the ``${NAME}`` placeholders expand.
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any

_REF = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")
# Reads JSON on stdin and prints the value at the path given as a JSON list (argv[1]); empty if absent.
_PICK = ("import json,sys\n"
         "d=json.load(sys.stdin)\n"
         "for k in json.loads(sys.argv[1]):\n"
         "    d=d[k]\n"
         "print(d if isinstance(d,str) else json.dumps(d))")


def dq(text: str) -> str:
    """``text`` as one double-quoted shell word in which only ``${NAME}`` placeholders expand."""
    out, last = [], 0
    for m in _REF.finditer(text):
        out.append(re.sub(r'([\\"$`])', r"\\\1", text[last:m.start()]))
        out.append(m.group(0))
        last = m.end()
    out.append(re.sub(r'([\\"$`])', r"\\\1", text[last:]))
    return '"' + "".join(out) + '"'


def placeholders(steps: list[dict[str, Any]]) -> list[str]:
    """The variables the developer must set (tokens and secrets), in first-use order."""
    captured = {v for s in steps for v in (s.get("capture") or {})}
    found: list[str] = []
    for s in steps:
        for m in _REF.finditer(json.dumps([s.get("path"), s.get("auth"), s.get("headers"), s.get("body")])):
            if m.group(1) not in captured and m.group(1) not in found:
                found.append(m.group(1))
    return found


def render(steps: list[dict[str, Any]], title: str, base_url: str = "http://127.0.0.1:8000") -> str:
    lines = [
        "#!/usr/bin/env bash",
        re.sub(r"[\r\n]", " ", f"# Reproduction: {title}"),
        "# Rebuilds the prior state the way the check did, then sends the violating request. Every HTTP",
        "# status is compared with the one recorded; the script exits 1 if any differs.",
        "# Synthetic target only. Set the placeholders below to the test accounts' own values.",
        "set -euo pipefail",
        f"BASE_URL=\"${{BASE_URL:-{base_url}}}\"",
        f"PICK={shlex.quote(_PICK)}",
    ]
    owner = {s["auth"][2:-1]: s.get("actor") or "anonymous"  # TOKEN_X -> the actor it was used for
             for s in steps if (s.get("auth") or "").startswith("${")}
    for name in placeholders(steps):
        if name in owner:
            hint = f"set {name} to a bearer token of test account {owner[name]}"
        else:
            hint = f"set {name} to the value of the test account ({name.split('_', 1)[1].lower()})"
        hint = re.sub(r"[^A-Za-z0-9@._ ()-]", "", hint)  # inside ${...:?} a quote or brace breaks the script
        lines.append(f": \"${{{name}:?{hint}}}\"")
    lines += ["mismatch=0", ""]
    for i, s in enumerate(steps, 1):
        who = s.get("actor") or "anonymous"
        lines.append(re.sub(r"[\r\n]", " ", f"# {i}. {s.get('label', '')} as {who}"))
        cmd = ["curl", "-sS", "-o", f"\"$TMP{i}\"", "-w", "'%{http_code}'", "-X", shlex.quote(s["method"]),
               dq("${BASE_URL}" + s["path"])]
        if s.get("auth"):
            cmd += ["-H", dq(f"Authorization: Bearer {s['auth']}")]
        for k, v in (s.get("headers") or {}).items():
            cmd += ["-H", dq(f"{k}: {v}")]
        if s.get("body") is not None:
            cmd += ["-H", "'Content-Type: application/json'", "--data-binary",
                    dq(json.dumps(s["body"], separators=(",", ":")))]
        lines += [f"TMP{i}=$(mktemp)", f"code=$({' '.join(cmd)})",
                  f"echo \"step {i}: HTTP $code (recorded {int(s.get('status') or 0)})\"",
                  f"[ \"$code\" = \"{int(s.get('status') or 0)}\" ] || mismatch=1"]
        for var, path in (s.get("capture") or {}).items():
            pick = f"python3 -c \"$PICK\" {shlex.quote(json.dumps(path))} < \"$TMP{i}\""
            lines.append(f"{var}=$({pick} || true)")
        lines += [f"rm -f \"$TMP{i}\"", ""]
    lines += ["if [ \"$mismatch\" = 0 ]; then echo 'reproduced: every status matches the recorded run'; "
              "else echo 'not reproduced exactly: see the statuses above'; fi",
              "exit \"$mismatch\""]
    return "\n".join(lines) + "\n"
