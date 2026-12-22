"""Registration date, registrar and abuse contact, from the registries' RDAP servers."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from .http import SourceError, get_json

BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\Z")


@dataclass
class Registration:
    created: str | None = None
    registrar: str | None = None
    abuse_email: str | None = None


class Client:
    def __init__(self, fetch: Callable = get_json):
        self._fetch = fetch
        self._servers: dict[str, str] | None = None

    def _server(self, domain: str) -> str | None:
        if self._servers is None:
            data = self._fetch(BOOTSTRAP)
            servers = {}
            try:
                for suffixes, urls in data["services"]:
                    url = next((u for u in urls if u.startswith("https://")), None)
                    if url:
                        servers.update((s.lower(), url.rstrip("/")) for s in suffixes)
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                raise SourceError("unexpected answer from IANA") from exc
            self._servers = servers
        parts = domain.split(".")
        for i in range(1, len(parts)):
            if server := self._servers.get(".".join(parts[i:])):
                return server
        return None

    def lookup(self, domain: str) -> Registration | None:
        """None when the registry publishes no RDAP data, as many country domains do."""
        server = self._server(domain)
        if server is None:
            return None
        try:
            data = self._fetch(f"{server}/domain/{domain}")
        except SourceError as exc:
            if exc.status == 404:
                return None
            raise
        return parse(data) if isinstance(data, dict) else None


def _entities(node: dict, depth: int = 0) -> Iterator[dict]:
    items = node.get("entities")
    if not isinstance(items, list) or depth > 3:
        return
    for item in items:
        if isinstance(item, dict):
            yield item
            yield from _entities(item, depth + 1)


def _vcard(entity: dict, name: str) -> str | None:
    try:
        for entry in entity["vcardArray"][1]:
            if entry[0] == name and isinstance(entry[3], str) and entry[3].strip():
                return entry[3].strip()
    except (KeyError, IndexError, TypeError):
        pass
    return None


def parse(data: dict) -> Registration:
    result = Registration()
    events = data.get("events")
    for event in events if isinstance(events, list) else []:
        if isinstance(event, dict) and event.get("eventAction") == "registration":
            try:
                moment = datetime.fromisoformat(str(event.get("eventDate")))
            except ValueError:
                continue
            if moment.tzinfo:
                moment = moment.astimezone(UTC)
            result.created = moment.date().isoformat()
    for entity in _entities(data):
        roles = entity.get("roles")
        roles = roles if isinstance(roles, list) else []
        if "registrar" in roles and not result.registrar:
            result.registrar = _vcard(entity, "fn")
        if "abuse" in roles and not result.abuse_email:
            email = (_vcard(entity, "email") or "").removeprefix("mailto:")
            if _EMAIL.match(email):
                result.abuse_email = email
    return result
