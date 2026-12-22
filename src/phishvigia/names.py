"""Domain name handling: validation, IDN conversion and registrable domains."""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

from publicsuffixlist import PublicSuffixList

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")


@lru_cache(maxsize=2)
def _psl(only_icann: bool) -> PublicSuffixList:
    return PublicSuffixList(only_icann=only_icann)


def label_to_ascii(label: str) -> str:
    label = unicodedata.normalize("NFC", label.lower())
    if label.isascii():
        return label
    return "xn--" + label.encode("punycode").decode("ascii")


def to_ascii(host: str) -> str:
    return ".".join(label_to_ascii(part) for part in host.split("."))


def to_unicode(host: str) -> str:
    """Readable form of a host. Undecodable labels are left as they are."""
    parts = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                decoded = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError, OverflowError):
                decoded = label
            label = decoded if decoded.isprintable() else label
        parts.append(label)
    return ".".join(parts)


def normalize(host: str) -> str:
    """Return a lower case ASCII host name, or raise ValueError."""
    host = to_ascii(host.strip().rstrip("."))
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        raise ValueError(f"not a valid domain name: {host!r}")
    if labels[-1].isdigit():
        raise ValueError(f"an IP address is not a domain name: {host!r}")
    return host


def registrable(host: str, *, only_icann: bool = False) -> str | None:
    """The part of a host that somebody registers.

    With the private section of the Public Suffix List (the default), a site on shared
    hosting such as brand.pages.dev counts as its own registration.
    """
    return _psl(only_icann).privatesuffix(host)


def split_registrable(host: str) -> tuple[str, str]:
    """Split a host's registrable domain in (label, suffix)."""
    base = registrable(host)
    if base is None:
        raise ValueError(f"{host!r} is a public suffix, not a domain you can register")
    label, _, suffix = base.partition(".")
    return label, suffix


def defang(host: str) -> str:
    """Make a domain impossible to click by accident: evil[.]com."""
    return host.replace(".", "[.]")
