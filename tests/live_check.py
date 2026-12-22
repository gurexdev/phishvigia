"""Try the real public services. Run by hand or weekly in CI; pytest does not collect it."""

import sys
from datetime import date

from phishvigia import certs, dnscheck, newdomains, rdap, webcheck
from phishvigia.http import SourceError

failed = False


def step(name, run, ok):
    global failed
    try:
        result = run()
        good = ok(result)
    except (SourceError, webcheck.WebError) as exc:
        result, good = exc, False
    # A free service that is down today is not a bug here. A wrong answer may be one.
    down = (
        isinstance(result, SourceError)
        and "empty" not in str(result)
        and (result.status is None or result.status >= 500)
    )
    failed |= not good and not down
    print("ok  " if good else "DOWN" if down else "FAIL", name, str(result)[:300], flush=True)


resolver = dnscheck.Resolver()
step("dns, exists", lambda: dnscheck.check("iana.org", resolver), lambda r: r.status == "active")
step(
    "dns, does not exist",
    lambda: dnscheck.check("phishvigia-does-not-exist-7f3a.com", resolver),
    lambda r: r.status == "absent",
)
step(
    "rdap", lambda: rdap.Client().lookup("wikipedia.org"), lambda r: r and r.created == "2001-01-13"
)
step("web", lambda: webcheck.inspect("example.com", ["example"]), lambda r: "Example" in r.title)
step(
    "certificates",
    lambda: certs.search("codegurex", expect_results=True),
    lambda r: "codegurex.com" in r,
)
step(
    "new domains",
    lambda: newdomains.Feed().search(["paypal"], (), date.today()),
    lambda r: r.names and not r.problem,
)
sys.exit(failed)
