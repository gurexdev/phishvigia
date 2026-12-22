"""Fictional scan to see a report without touching the network."""

from __future__ import annotations

from datetime import date, timedelta

from . import webcheck
from .config import Brand, Config
from .engine import Scan, Services, scan
from .newdomains import Matches
from .rdap import Registration

DOMAIN = "banconube.example"


def run(today: date) -> Scan:
    def ago(days: int) -> str:
        return (today - timedelta(days=days)).isoformat()

    page = webcheck.WebResult
    # name -> (mail, registration, page)
    world = {
        DOMAIN: (True, None, None),
        "banconube-seguro.example": (
            True,
            Registration(ago(4), "Registrador Demo", "abuse@registrar.example"),
            page(200, "banconube-seguro.example", "BancoNube | Ingreso", True, True),
        ),
        "banc0nube.example": (
            False,
            Registration(ago(120), "Registrador Demo", "abuse@registrar.example"),
            page(200, "banc0nube.example", "Bienvenido", False, False),
        ),
        "banconube.example.portal-clientes.example": (
            False,
            Registration(ago(60), "Hosting Demo", None),
            page(200, "banconube.example.portal-clientes.example", "Verifica tu cuenta", True),
        ),
        "bancnube.example": (
            False,
            Registration(ago(400), "Registrador Demo", None),
            page(200, "bancnube.example", "Domain for sale", parked=True),
        ),
        "banco-nube.example": (
            False,
            Registration(ago(2900), "Otro Registrador", None),
            page(200, "banco-nube.example", "Nube: muebles para banco"),
        ),
    }

    class Resolver:
        def query(self, name: str, kind: str) -> list[str] | None:
            if name not in world:
                return None
            return {
                "NS": ["ns1.dns.example"],
                "A": ["192.0.2.10"],
                "MX": ["mail." + name] if world[name][0] else [],
            }.get(kind, [])

    class Registrations:
        def lookup(self, domain: str) -> Registration | None:
            if domain == "portal-clientes.example":
                domain = "banconube.example.portal-clientes.example"
            return world[domain][1]

    class NewDomains:
        def search(self, *_args) -> Matches:
            return Matches()

    def certificates(_keyword: str, **_options) -> dict[str, str]:
        return {"banconube.example.portal-clientes.example": "subdomain"}

    services = Services(
        Resolver(),  # type: ignore[arg-type]
        certificates,
        NewDomains(),  # type: ignore[arg-type]
        Registrations(),  # type: ignore[arg-type]
        lambda host, _keywords: world[host][2] or page(200, host),
    )
    brand = Brand(DOMAIN, "BancoNube")
    return scan(brand, Config([brand]), {}, services, today)[0]
