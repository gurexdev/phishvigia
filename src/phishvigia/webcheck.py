"""Look at the home page of a suspicious domain without trusting it.

The site is hostile by assumption: it may point at internal addresses, never stop sending
data or hide control codes in its title. Only public addresses are contacted, one GET per
hop, with limits on time and size. Scripts are never run and nothing is submitted.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass
from html import unescape

MAX_BYTES = 512_000
MAX_REDIRECTS = 5
TOTAL_SECONDS = 15.0
_PORTS = {"http": 80, "https": 443}

_TITLE = re.compile(r"<title[^>]{0,200}>(.{0,1000}?)</title", re.I | re.S)
_PASSWORD = re.compile(r"<input\b[^>]{0,1000}\btype\s*=\s*[\"']?password", re.I)
_CODE = re.compile(r"<(script|style)\b.*?(?:</\1\s*>|\Z)", re.I | re.S)
_TAG = re.compile(r"<[^>]*>")
_PARKED = (
    "domain is for sale", "domain may be for sale", "buy this domain", "domain for sale",
    "este dominio está en venta", "dominio en venta", "this domain is parked", "parked free",
    "sedoparking", "hugedomains", "dan.com", "afternic",
)  # fmt: skip


class WebError(Exception):
    pass


@dataclass
class WebResult:
    status: int
    final_host: str
    title: str = ""
    login_form: bool = False
    mentions_brand: bool = False
    parked: bool = False


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        for inner in (ip.ipv4_mapped, ip.sixtofour):
            if inner is not None:
                ip = inner
                break
        else:
            if ip in ipaddress.ip_network("64:ff9b::/96"):
                ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


def _public_address(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise WebError("the name does not resolve") from exc
    addresses = [str(info[4][0]) for info in infos]
    if not addresses or not all(is_public(a) for a in addresses):
        raise WebError("the name points to a private address")
    return addresses[0]


def _tls_context() -> ssl.SSLContext:
    # Certificates are not verified on purpose. The page is evidence, not a trusted
    # source, and a phishing site with a bad certificate still has to be examined.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _get(scheme: str, host: str, target: str, deadline: float) -> tuple[int, str | None, bytes]:
    port = _PORTS[scheme]
    # Connect to the address that was checked, so a second DNS answer cannot replace it.
    address = _public_address(host, port)
    timeout = min(6.0, deadline - time.monotonic())
    if timeout <= 0:
        raise WebError("took too long")
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
        connection.sock = sock
        if scheme == "https":
            connection.sock = _tls_context().wrap_socket(sock, server_hostname=host)
        connection.request(
            "GET",
            target,
            headers={
                "Host": host,
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "Accept": "text/html",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        body = bytearray()
        while len(body) < MAX_BYTES:
            if time.monotonic() > deadline:
                raise WebError("took too long")
            chunk = response.read1(min(65536, MAX_BYTES - len(body)))
            if not chunk:
                break
            body += chunk
        return response.status, response.getheader("Location"), bytes(body)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise WebError(str(exc) or type(exc).__name__) from exc
    finally:
        connection.close()


def fetch(host: str) -> tuple[int, str, str]:
    """Return status, final host and HTML."""
    deadline = time.monotonic() + TOTAL_SECONDS
    last = WebError("no answer")
    for scheme in ("https", "http"):
        try:
            return _follow(scheme, host, deadline)
        except WebError as exc:
            last = exc
    raise last


def _follow(scheme: str, host: str, deadline: float) -> tuple[int, str, str]:
    target = "/"
    for _ in range(MAX_REDIRECTS + 1):
        status, location, body = _get(scheme, host, target, deadline)
        if status not in (301, 302, 303, 307, 308) or not location:
            return status, host, body.decode("utf-8", "replace")
        try:
            url = urllib.parse.urlsplit(
                urllib.parse.urljoin(f"{scheme}://{host}{target}", location)
            )
            port = url.port
        except ValueError as exc:
            raise WebError("invalid redirect") from exc
        if url.scheme not in _PORTS or not url.hostname or port not in (None, _PORTS[url.scheme]):
            raise WebError("redirect to an address that is not examined")
        scheme, host = url.scheme, url.hostname
        target = urllib.parse.quote(url.path or "/", safe="/%:@!$&'()*+,;=~-._")
        if url.query:
            target += "?" + urllib.parse.quote(url.query, safe="/%:@!$&'()*+,;=~-._?")
    raise WebError("too many redirects")


def clean(text: str, limit: int = 120) -> str:
    """Printable text on one line, safe for terminals and messages."""
    text = " ".join(unescape(text).split())
    text = "".join(c for c in text if c.isprintable())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def analyze(status: int, final_host: str, html: str, host: str, keywords: list[str]) -> WebResult:
    title = _TITLE.search(html)
    text = unescape(_TAG.sub(" ", _CODE.sub(" ", html))).lower()
    # "brand-login.com is for sale" names the domain, not the brand.
    for own in (host, final_host):
        text = text.replace(own, " ")
    return WebResult(
        status=status,
        final_host=final_host,
        title=clean(title.group(1)) if title else "",
        login_form=bool(_PASSWORD.search(html)),
        mentions_brand=any(k in text for k in keywords),
        parked=any(p in html.lower() for p in _PARKED),
    )


def inspect(host: str, keywords: list[str]) -> WebResult:
    status, final_host, html = fetch(host)
    return analyze(status, final_host, html, host, keywords)
