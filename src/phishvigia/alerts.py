"""Alert channels. Credentials come only from environment variables."""

from __future__ import annotations

import http.client
import json
import os
import smtplib
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from email.message import EmailMessage

from .config import ConfigError
from .engine import label
from .i18n import Translator
from .state import RANK

MAX_LINES = 15


class AlertError(Exception):
    """Delivery failed. The message never contains an address or a token."""


def select(events: list[dict], minimum: str) -> list[dict]:
    """Events worth interrupting somebody for."""
    return [e for e in events if e["event"] != "gone" and RANK[e["level"]] >= RANK[minimum]]


def message(brand: str, events: list[dict], t: Translator) -> tuple[str, str]:
    count = len(events)
    title = t("alert.title.one" if count == 1 else "alert.title", n=count, brand=brand)
    lines = [
        f"• {label(e['domain'])}: {t('event.' + e['event'])}. {t('level.' + e['level'])}."
        for e in events[:MAX_LINES]
    ]
    if count > MAX_LINES:
        lines.append(t("alert.more", n=count - MAX_LINES))
    return title, "\n".join(lines)


def _post(url: str, payload: dict) -> None:
    request = urllib.request.Request(  # noqa: S310 - https enforced in channels()
        url, json.dumps(payload).encode(), {"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=20):  # noqa: S310
            pass
    except urllib.error.HTTPError as exc:
        raise AlertError(f"HTTP {exc.code}") from None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # The address can hold a secret and some errors quote it.
        raise AlertError(type(exc).__name__) from None


def _telegram(token: str, chat: str) -> Callable[[str, str], None]:
    def send(title: str, body: str) -> None:
        _post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            {
                "chat_id": chat,
                "text": f"{title}\n\n{body}"[:4000],
                "link_preview_options": {"is_disabled": True},
            },
        )

    return send


def _webhook(url: str) -> Callable[[str, str], None]:
    def send(title: str, body: str) -> None:
        text = f"{title}\n\n{body}"[:1900]
        if "discord" in url.split("/")[2]:
            # Without allowed_mentions, a page title could ping a whole server.
            _post(url, {"content": text, "allowed_mentions": {"parse": []}})
        else:
            _post(url, {"text": text})

    return send


def _email(env: Mapping[str, str]) -> Callable[[str, str], None]:
    host = env["PHISHVIGIA_SMTP_HOST"]
    try:
        port = int(env.get("PHISHVIGIA_SMTP_PORT") or 587)
    except ValueError:
        raise ConfigError("PHISHVIGIA_SMTP_PORT must be a number") from None
    user, password = env.get("PHISHVIGIA_SMTP_USER"), env.get("PHISHVIGIA_SMTP_PASSWORD")

    def send(title: str, body: str) -> None:
        mail = EmailMessage()
        try:
            mail["Subject"] = title
            mail["From"] = env.get("PHISHVIGIA_EMAIL_FROM") or user or env["PHISHVIGIA_EMAIL_TO"]
            mail["To"] = env["PHISHVIGIA_EMAIL_TO"]
            mail.set_content(body)
            context = ssl.create_default_context()
            if port == 465:
                server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=20, context=context)
            else:
                server = smtplib.SMTP(host, port, timeout=20)
            with server:
                if port != 465:
                    server.starttls(context=context)
                if user and password:
                    server.login(user, password)
                server.send_message(mail)
        except (OSError, smtplib.SMTPException, ValueError) as exc:
            raise AlertError(type(exc).__name__) from None

    return send


def channels(env: Mapping[str, str] = os.environ) -> dict[str, Callable[[str, str], None]]:
    """Channels whose variables are set. A half-configured one is an error, not silence."""
    found: dict[str, Callable[[str, str], None]] = {}

    def group(*names: str) -> bool:
        missing = [n for n in names if not env.get(n)]
        if missing and len(missing) < len(names):
            raise ConfigError(f"missing environment variable: {', '.join(missing)}")
        return not missing

    if group("PHISHVIGIA_TELEGRAM_TOKEN", "PHISHVIGIA_TELEGRAM_CHAT"):
        found["telegram"] = _telegram(
            env["PHISHVIGIA_TELEGRAM_TOKEN"], env["PHISHVIGIA_TELEGRAM_CHAT"]
        )
    if url := env.get("PHISHVIGIA_WEBHOOK_URL"):
        if not url.startswith("https://"):
            raise ConfigError("PHISHVIGIA_WEBHOOK_URL must start with https://")
        found["webhook"] = _webhook(url)
    if group("PHISHVIGIA_SMTP_HOST", "PHISHVIGIA_EMAIL_TO"):
        found["email"] = _email(env)
    return found


def deliver(
    pending: dict[str, list[dict]],
    brand: str,
    available: Mapping[str, Callable[[str, str], None]],
    t: Translator,
) -> list[tuple[str, str | None]]:
    """Send what is pending. What fails stays in `pending` for the next scan."""
    results: list[tuple[str, str | None]] = []
    for name in list(pending):
        if name not in available or not pending[name]:
            del pending[name]
            continue
        try:
            available[name](*message(brand, pending[name], t))
        except AlertError as exc:
            results.append((name, str(exc)))
        else:
            del pending[name]
            results.append((name, None))
    return results
