"""Record a HAR per role with a headless browser, as *input* for Preflight (optional; Issue 8).

Preflight itself never drives a browser: every request it sends goes through ``preflight/safety/gateway.py``
(the single-egress rule), and a browser opens its own connections. So this script lives outside
``preflight/``: a person runs it before a test, against the local synthetic target only, and points the
config's ``inputs.har`` at the file it writes. Preflight then reads the HAR like any recorded journey.

For each account in the config it opens a fresh browser context that records a HAR, loads the front-end
bundle the target serves, logs in with that bundle's own ``login`` and runs its read-only calls (no POST
other than the login, nothing that changes state). Credentials come from the same vault as Preflight's.

    pip install playwright && python -m playwright install chromium   # not in requirements.txt
    python tools/record_har.py --config demo/config.yaml --out target/data/browser --role agent

Only a loopback base URL is accepted.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# The read-only journey, in the bundle's own words: functions it exports, run in order after login.
JOURNEY = """async ({email, password}) => {
  const api = await import("/static/app.js");
  let token = "";
  globalThis.auth = () => token ? {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
                                : {"Content-Type": "application/json"};
  const json = async (r) => (r.ok ? r.json() : {});
  const session = await json(await api.login(email, password));
  token = session.token || "";
  if (!token) return "login failed";
  const me = await json(await api.me());
  await api.search("PAR");
  const list = await json(await api.listBookings());
  const first = (list.bookings || [])[0];
  if (first) await api.bookingDetail(first.id);
  if (first && first.customer_id) await api.customer(first.customer_id);
  await api.wallet();
  await api.listUsers();
  if (me.tenant_id) await api.tenantUsers(me.tenant_id);
  return "ok";
}"""


def loopback(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--config", default="demo/config.yaml")
    ap.add_argument("--out", default="target/data/browser", help="file prefix; one HAR per account")
    ap.add_argument("--role", action="append", help="record only these roles (repeatable)")
    args = ap.parse_args(argv)

    from preflight.orchestrator.config import ConfigError, load_config

    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not loopback(cfg.base_url):
        print(f"error: {cfg.base_url} is not a loopback address; this script records the local synthetic "
              "target only", file=sys.stderr)
        return 2
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("error: playwright is not installed (optional): pip install playwright && "
              "python -m playwright install chromium", file=sys.stderr)
        return 3
    accounts = [a for a in cfg.accounts if not args.role or a.role in args.role]
    base = cfg.base_url.rstrip("/")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            for a in accounts:
                har = Path(f"{args.out}_{a.name}.har")
                har.parent.mkdir(parents=True, exist_ok=True)
                ctx = browser.new_context(record_har_path=str(har), record_har_url_filter=f"{base}/api/**")
                page = ctx.new_page()
                # the page may reach the target and nothing else
                page.route(lambda u: not u.startswith(base + "/"), lambda route: route.abort())
                page.goto(base + "/static/app.js")
                result = page.evaluate(JOURNEY, {"email": a.email, "password": a.password})
                ctx.close()  # writes the HAR
                print(f"{a.name} ({a.role}): {result}, HAR at {har}")
        finally:
            browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
