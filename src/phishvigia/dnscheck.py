"""Find out which candidate domains exist."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import dns.exception
import dns.resolver

from .names import registrable

ACTIVE, ABSENT, UNKNOWN = "active", "absent", "unknown"


@dataclass
class DnsResult:
    status: str
    ns: list[str] = field(default_factory=list)
    a: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    # False when a query failed, so an empty list is not proof of absence.
    complete: bool = True


class Resolver:
    def __init__(self, nameservers: list[str] | None = None, timeout: float = 4.0):
        self._resolver = dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self._resolver.nameservers = nameservers
        self._resolver.timeout = timeout / 2
        self._resolver.lifetime = timeout

    def query(self, name: str, kind: str) -> list[str] | None:
        """Records, [] when there are none, or None when the name does not exist.

        Raises dns.exception.DNSException when the answer could not be obtained.
        """
        try:
            answer = self._resolver.resolve(name + ".", kind, search=False)
        except dns.resolver.NXDOMAIN:
            return None
        except dns.resolver.NoAnswer:
            return []
        if kind == "MX":
            hosts = [str(r.exchange).rstrip(".").lower() for r in answer]
            # A single "." is a null MX (RFC 7505): the domain refuses mail.
            return sorted(h for h in hosts if h)
        return sorted(str(r).rstrip(".").lower() for r in answer)


def check(name: str, resolver: Resolver) -> DnsResult:
    is_registration = registrable(name, only_icann=True) == name
    first = "NS" if is_registration else "A"
    records: dict[str, list[str]] = {"NS": [], "A": [], "AAAA": [], "MX": []}
    complete = True
    for kind in (first, *(k for k in records if k != first)):
        try:
            found = resolver.query(name, kind)
        except dns.exception.DNSException:
            complete = False
            if kind == first:
                # Most often a broken delegation or a timeout. Never report it as free.
                return DnsResult(UNKNOWN, complete=False)
            continue
        if found is None:
            return DnsResult(ABSENT)
        records[kind] = found
        # Some registries and providers answer A for any name; a real registration has NS.
        if kind == "NS" and is_registration and not found:
            return DnsResult(ABSENT)
    addresses = records["A"] + records["AAAA"]
    if not is_registration and not addresses and not records["MX"]:
        return DnsResult(ABSENT if complete else UNKNOWN, complete=complete)
    return DnsResult(ACTIVE, records["NS"], addresses, records["MX"], complete)


def check_many(
    names: Iterable[str],
    resolver: Resolver,
    workers: int = 32,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, DnsResult]:
    names = list(names)
    results: dict[str, DnsResult] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        answers = pool.map(lambda n: check(n, resolver), names)
        for done, (name, result) in enumerate(zip(names, answers, strict=True), 1):
            results[name] = result
            if progress:
                progress(done, len(names))
    return results
