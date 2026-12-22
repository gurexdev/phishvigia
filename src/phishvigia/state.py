"""What is already known about each brand, kept in one readable JSON file."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

VERSION = 1
RANK = {"low": 0, "medium": 1, "high": 2}


class StateError(Exception):
    pass


def empty() -> dict:
    return {"version": VERSION, "brands": {}}


def load(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return empty()
    except (OSError, ValueError) as exc:
        # Starting from zero would alert again about everything and lose the history.
        raise StateError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != VERSION:
        raise StateError(f"{path} was not written by this version of PhishVigia")
    return data


def write_text(path: Path, text: str) -> None:
    """Replace a file in one step, so an interruption never leaves half of it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as file:
            file.write(text)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def save(path: Path, data: dict) -> None:
    write_text(path, json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True) + "\n")


def changes(previous: dict | None, current: dict) -> list[str]:
    """What happened to one domain since the last scan."""
    if previous is None or previous["status"] == "gone":
        return ["new"]
    found = []
    if current["mx"] and not previous["mx"]:
        found.append("mail_enabled")
    before, now = previous.get("web") or {}, current.get("web") or {}
    if now.get("login_form") and not before.get("login_form"):
        found.append("login_appeared")
    if RANK[current["level"]] > RANK[previous["peak"]]:
        found.append("level_up")
    return found
