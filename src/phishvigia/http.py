"""Small JSON client for the public services PhishVigia consults."""

from __future__ import annotations

import http.client
import json
import shutil
import urllib.error
import urllib.request
from typing import BinaryIO

from . import __version__

USER_AGENT = f"phishvigia/{__version__} (+https://github.com/gurexdev/phishvigia)"


class SourceError(Exception):
    """A public service did not give a usable answer."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def get_json(url: str, *, timeout: float = 20, max_bytes: int = 40_000_000):
    if not url.startswith("https://"):
        raise SourceError("only https addresses are allowed")
    request = urllib.request.Request(  # noqa: S310 - scheme checked above
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json, application/rdap+json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise SourceError(f"HTTP {exc.code}", exc.code) from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise SourceError(str(exc) or type(exc).__name__) from exc
    if len(body) > max_bytes:
        raise SourceError("the answer is too large")
    try:
        return json.loads(body)
    except ValueError as exc:
        raise SourceError("the answer is not JSON") from exc


def download(url: str, file: BinaryIO, *, timeout: float = 60) -> None:
    """Save a large file. An incomplete transfer is an error."""
    if not url.startswith("https://"):
        raise SourceError("only https addresses are allowed")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            shutil.copyfileobj(response, file, 1 << 20)
    except urllib.error.HTTPError as exc:
        raise SourceError(f"HTTP {exc.code}", exc.code) from exc
    except (OSError, http.client.HTTPException) as exc:
        raise SourceError(str(exc) or type(exc).__name__) from exc
