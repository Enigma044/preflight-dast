"""``python -m preflight.orchestrator --config demo/config.yaml``: watch every deploy until stopped.

A human must confirm the proposed invariants and approve reserved actions (control-room UI or the
CLIs in preflight.discovery.rulebook / preflight.safety.approval).

Stop it with Ctrl-C or SIGTERM. Started again with the same ``out_dir``, it carries on where it
stopped: a deploy it already finished is not checked again, one it was in the middle of is redone.
"""

import argparse
import signal
import sys

from .config import ConfigError
from .factory import build


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m preflight.orchestrator",
                                     description="Watch every deploy until stopped.")
    parser.add_argument("--config", default="demo/config.yaml", help="run config (default: %(default)s)")
    args = parser.parse_args(argv)  # a bad command line exits 2 with a usage message
    try:
        orch = build(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    # A service manager stops with SIGTERM: end at the next safe point so the checkpoint is written.
    signal.signal(signal.SIGTERM, lambda signum, frame: orch.stop("stopped by SIGTERM"))
    result = orch.run()
    print(f"run finished: {result}; state={orch.state}")
    return 0 if result == "stopped" else 1


if __name__ == "__main__":
    raise SystemExit(main())
