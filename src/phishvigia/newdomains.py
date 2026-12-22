"""Search the domains registered in the last week, from a public daily list.

It finds what cannot be guessed, wherever the brand appears: my-brand-prizes.shop. The list
is published by hagezi/nrd (GPL-3.0) and downloaded when needed; PhishVigia does not ship it.
"""

from __future__ import annotations

import re
import tempfile
import unicodedata
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime

from .http import SourceError, download
from .names import normalize, registrable, to_unicode

URL = "https://raw.githubusercontent.com/hagezi/nrd/main/domains/nrd7.txt"
MAX_AGE_DAYS = 4


@dataclass
class Matches:
    names: list[str] = field(default_factory=list)
    # Why the list cannot be fully trusted today, if so.
    problem: str = ""


def _plain(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c))


def match(
    lines: Iterable[str], keywords: Collection[str], known: Collection[str], today: date
) -> Matches:
    """Names that contain a keyword, plus any of the `known` candidates."""
    plain = [_plain(k) for k in keywords]
    found: set[str] = set()
    count = expected = 0
    updated: date | None = None
    for line in lines:
        line = line.strip()
        if line.startswith("#"):
            if m := re.match(r"# Number of entries: (\d+)", line):
                expected = int(m[1])
            elif m := re.match(r"# Last modified: (\d+ \w+ \d+)", line):
                try:
                    updated = datetime.strptime(m[1], "%d %b %Y").date()  # noqa: DTZ007
                except ValueError:
                    updated = None
            continue
        if not line:
            continue
        count += 1
        readable = _plain(to_unicode(line)) if "xn--" in line else line
        if line in known or any(k in readable for k in plain):
            try:
                found.add(registrable(normalize(line)) or line)
            except ValueError:
                continue
    result = Matches(sorted(found))
    if not count or count < expected * 0.99:
        result.problem = f"{count}/{expected}"
    elif updated is None or (today - updated).days > MAX_AGE_DAYS:
        result.problem = str(updated)
    return result


class Feed:
    """The list, downloaded once and searched for every brand."""

    def __init__(self, fetch: Callable = download):
        self._fetch = fetch
        self._file = None

    def search(self, keywords: Collection[str], known: Collection[str], today: date) -> Matches:
        if self._file is None:
            file = tempfile.TemporaryFile("w+b")  # noqa: SIM115 - closed with the object
            self._fetch(URL, file)
            self._file = file
        self._file.seek(0)
        lines = (line.decode("ascii", "replace") for line in self._file)
        result = match(lines, keywords, known, today)
        if not result.names and result.problem.startswith("0/"):
            raise SourceError("the list is empty")
        return result
