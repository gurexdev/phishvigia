"""One scan of one brand: gather, check, score and compare with the last time."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import date

from . import certs, dnscheck, newdomains, rdap, score, state, variants, webcheck
from .config import Brand, Config
from .http import SourceError
from .names import defang, label_to_ascii, registrable, to_unicode

MAX_CERTIFICATE_NAMES = 1000
MIN_KEYWORD = 5


class ScanError(Exception):
    """The scan could not be trusted, so there is no result."""


@dataclass
class Services:
    resolver: dnscheck.Resolver
    search_certificates: Callable[..., dict[str, str]]
    new_domains: newdomains.Feed
    registrations: rdap.Client
    inspect_web: Callable[[str, list[str]], webcheck.WebResult]

    @classmethod
    def real(cls, config: Config) -> Services:
        return cls(
            dnscheck.Resolver(config.nameservers),
            certs.search,
            newdomains.Feed(),
            rdap.Client(),
            webcheck.inspect,
        )


@dataclass
class Scan:
    brand: Brand
    day: date
    findings: list[dict]
    events: list[dict]
    checked: int
    unchecked: int
    # Source -> [status, detail]; status is ok, partial, failed, off or skipped.
    sources: dict[str, list[str]] = field(default_factory=dict)


def scan(
    brand: Brand,
    config: Config,
    known: dict[str, dict],
    services: Services,
    today: date,
    progress: Callable[[str, int, int], None] = lambda *_: None,
) -> tuple[Scan, dict[str, dict]]:
    """Return the scan and the new set of known domains. `known` is not modified."""
    own = dnscheck.check(brand.domain, services.resolver)
    if own.status != dnscheck.ACTIVE:
        # Without this check a broken connection would look like "no threats found".
        raise ScanError(brand.domain)

    sources: dict[str, list[str]] = {}
    candidates = variants.generate(brand.domain)
    for name, kind in _certificates(brand, config, services, sources, progress).items():
        candidates.setdefault(name, kind)
    listed = _new_domains(brand, config, services, set(candidates), today, sources, progress)
    for name in listed:
        candidates.setdefault(name, "recent")
    # Names found in the past stay under watch even if a source no longer lists them.
    for name, record in known.items():
        candidates.setdefault(name, record["kind"])
    candidates = {
        name: kind
        for name, kind in candidates.items()
        if not brand.is_owned(name) and not brand.is_ignored(name)
    }

    results = _dns(candidates, services, progress)
    unchecked = sum(r.status == dnscheck.UNKNOWN for r in results.values())
    sources["dns"] = ["partial", str(unchecked)] if unchecked else ["ok", ""]

    records: dict[str, dict] = {}
    active: list[dict] = []
    for name, result in results.items():
        before = known.get(name)
        if result.status == dnscheck.ACTIVE:
            alive = before if before and before["status"] == "active" else None
            record = {
                "domain": name,
                "kind": candidates[name],
                "status": "active",
                "ns": result.ns,
                "a": result.a,
                "mx": result.mx,
                "created": alive["created"] if alive else None,
                "registrar": alive["registrar"] if alive else None,
                "abuse_email": alive["abuse_email"] if alive else None,
                "listed": alive["listed"] if alive else None,
                "web": None,
                "first_seen": alive["first_seen"] if alive else today.isoformat(),
                "last_seen": today.isoformat(),
            }
            if alive and not result.complete:
                for key in ("ns", "a", "mx"):
                    record[key] = record[key] or alive[key]
            if name in listed and not record["listed"]:
                record["listed"] = today.isoformat()
            records[name] = record
            active.append(record)
        elif before and result.status == dnscheck.UNKNOWN:
            records[name] = before
        elif before:
            records[name] = {**before, "status": "gone"}

    _registrations(active, config, services, sources, progress)
    _web(active, brand, config, services, sources, progress)

    events: list[dict] = []
    for record in active:
        record["score"], record["level"], record["reasons"] = score.score(record, today)
        before = known.get(record["domain"])
        if before and before["status"] != "active":
            before = None
        # The same news is told once per registration, even if a site goes up and down.
        told = before["told"] if before else []
        new = [e for e in state.changes(before, record) if e == "level_up" or e not in told]
        record["told"] = [*told, *(e for e in new if e not in told)]
        ranks = [record["level"], *([before["peak"]] if before else [])]
        record["peak"] = max(ranks, key=state.RANK.__getitem__)
        events += [_event(record, e, today) for e in new]
    for name, record in records.items():
        if record["status"] == "gone" and known[name]["status"] == "active":
            events.append(_event(record, "gone", today))

    findings = sorted(
        (r for r in records.values() if r["status"] == "active"),
        key=lambda r: (-r["score"], r["domain"]),
    )
    order = {"high": 0, "medium": 1, "low": 2}
    events.sort(key=lambda e: (e["event"] == "gone", order[e["level"]], e["domain"]))
    return Scan(brand, today, findings, events, len(candidates), unchecked, sources), records


def _event(record: dict, event: str, today: date) -> dict:
    return {
        "domain": record["domain"],
        "event": event,
        "level": record["level"],
        "kind": record["kind"],
        "date": today.isoformat(),
    }


def _searchable(brand: Brand) -> list[str]:
    # "sol" appears inside thousands of unrelated names.
    return [k for k in brand.keywords if len(k) >= MIN_KEYWORD]


def _new_domains(brand, config, services, candidates, today, sources, progress) -> set[str]:
    if not config.use_new:
        sources["new_domains"] = ["off", ""]
        return set()
    progress("new_domains", 0, 1)
    try:
        result = services.new_domains.search(_searchable(brand), candidates, today)
    except SourceError as exc:
        sources["new_domains"] = ["failed", str(exc)]
        return set()
    progress("new_domains", 1, 1)
    sources["new_domains"] = ["partial", result.problem] if result.problem else ["ok", ""]
    return set(result.names)


def _certificates(brand, config, services, sources, progress) -> dict[str, str]:
    if not config.use_ct:
        sources["certificates"] = ["off", ""]
        return {}
    keywords = [label_to_ascii(k) for k in _searchable(brand)]
    if not keywords:
        sources["certificates"] = ["skipped", ""]
        return {}
    found: dict[str, str] = {}
    errors = []
    for i, keyword in enumerate(keywords, 1):
        progress("certificates", i, len(keywords))
        try:
            found.update(
                services.search_certificates(
                    keyword, expect_results=brand.domain.startswith(keyword)
                )
            )
        except SourceError as exc:
            errors.append(str(exc))
    found = {n: k for n, k in found.items() if not brand.is_owned(n) and not brand.is_ignored(n)}
    if errors:
        status = "failed" if len(errors) == len(keywords) else "partial"
        sources["certificates"] = [status, errors[0]]
    elif len(found) > MAX_CERTIFICATE_NAMES:
        sources["certificates"] = ["partial", f"{MAX_CERTIFICATE_NAMES}/{len(found)}"]
    else:
        sources["certificates"] = ["ok", ""]
    return dict(sorted(found.items())[:MAX_CERTIFICATE_NAMES])


def _dns(candidates, services, progress) -> dict[str, dnscheck.DnsResult]:
    results = dnscheck.check_many(
        candidates, services.resolver, progress=lambda d, t: progress("dns", d, t)
    )
    # Resolvers drop queries when they come too fast: ask again, slowly.
    again = [n for n, r in results.items() if r.status == dnscheck.UNKNOWN]
    if again:
        results.update(dnscheck.check_many(again, services.resolver, workers=8))
    return results


def _registrations(active, config, services, sources, progress) -> None:
    if not config.use_rdap:
        sources["rdap"] = ["off", ""]
        return
    todo = [r for r in active if not r["created"]]
    errors = []
    for i, record in enumerate(todo, 1):
        progress("rdap", i, len(todo))
        try:
            info = services.registrations.lookup(
                registrable(record["domain"], only_icann=True) or record["domain"]
            )
        except SourceError as exc:
            errors.append(str(exc))
            continue
        if info:
            record.update(asdict(info))
    if errors:
        sources["rdap"] = ["failed" if len(errors) == len(todo) else "partial", errors[0]]
    else:
        sources["rdap"] = ["ok", ""]


def _web(active, brand, config, services, sources, progress) -> None:
    if not config.use_web:
        sources["web"] = ["off", ""]
        return
    todo = [r for r in active if r["a"]]

    def look(record: dict) -> None:
        try:
            result = services.inspect_web(record["domain"], brand.keywords)
        except webcheck.WebError:
            return  # No site is a normal answer, not a failure.
        record["web"] = asdict(result) | {"to_official": brand.is_owned(result.final_host)}

    with ThreadPoolExecutor(max_workers=8) as pool:
        for i, _ in enumerate(pool.map(look, todo), 1):
            progress("web", i, len(todo))
    sources["web"] = ["ok", ""]


def label(domain: str) -> str:
    """Readable name for lists: shows the Unicode form of an IDN next to the real one."""
    readable = to_unicode(domain)
    return defang(domain) if readable == domain else f"{defang(readable)} ({defang(domain)})"
