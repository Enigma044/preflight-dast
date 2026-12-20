"""``python -m preflight.orchestrator --config demo/config.yaml``: run one release-safety loop.

A human must confirm the proposed invariants and approve reserved actions (control-room UI or the
CLIs in preflight.discovery.rulebook / preflight.safety.approval).
"""

import argparse
import sys

from .config import ConfigError
from .factory import build


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m preflight.orchestrator",
                                     description="Run one release-safety loop.")
    parser.add_argument("--config", default="demo/config.yaml", help="run config (default: %(default)s)")
    args = parser.parse_args(argv)  # a bad command line exits 2 with a usage message
    try:
        orch = build(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    result = orch.run()
    print(f"run finished: {result}; state={orch.state}")
    return 0 if result == "done" else 1


if __name__ == "__main__":
    raise SystemExit(main())
