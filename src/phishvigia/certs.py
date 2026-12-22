"""Search public Certificate Transparency logs through crt.sh.

This finds names that start with the brand and nobody could guess in advance, such as
brand-prizes-2026.com, and brands hidden in a subdomain, such as brand.com.evil.example.

crt.sh only supports searches by prefix. Asked for "%brand%", it answers an empty list or a
404 instead of an error, so an empty answer is not taken as "nothing found" on its own.
"""

from __future__ import annotations

import time
import urllib.parse
from collections.abc import Callable

from .http import SourceError, get_json
from .names import normalize, registrable, to_unicode


def search(
    keyword: str,
    *,
    expect_results: bool = False,
    fetch: Callable = get_json,
    attempts: int = 3,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, str]:
    """Map each suspicious name to the technique: 'certificate' or 'subdomain'.

    Set `expect_results` when the keyword is the brand's own domain name, whose
    certificates must appear. Then an empty answer is a failure of the service.
    """
    query = urllib.parse.urlencode({"q": f"{keyword}%", "output": "json"})
    for attempt in range(1, attempts + 1):
        try:
            rows = fetch(f"https://crt.sh/?{query}", timeout=90)
            if expect_results and not rows:
                raise SourceError("empty answer")
            break
        except SourceError:
            if attempt == attempts:
                raise
            # crt.sh is a free service that often answers 502 under load.
            sleep(15 * attempt)
    if not isinstance(rows, list):
        raise SourceError("unexpected answer")

    found: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        for raw in f"{row.get('name_value', '')}\n{row.get('common_name', '')}".split("\n"):
            try:
                host = normalize(raw.strip().removeprefix("*."))
            except ValueError:
                continue
            base = registrable(host)
            if base is None:
                continue
            if keyword in to_unicode(base):
                found[base] = "certificate"
            elif keyword in to_unicode(host):
                found.setdefault(host.removeprefix("www."), "subdomain")
    return found
