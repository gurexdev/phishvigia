"""Command line."""

from __future__ import annotations

import argparse
import locale
import sys
import time
from datetime import date, datetime
from pathlib import Path

from . import __version__, alerts, config, demo, engine, report, state
from .i18n import Translator
from .names import normalize

DEFAULT_CONFIG = Path("phishvigia.toml")


def _system_language() -> str:
    try:
        name = (locale.getlocale()[0] or "").lower()
    except ValueError:
        name = ""
    # "es_EC" on Linux and macOS, "Spanish_Ecuador" on Windows.
    return "es" if name.startswith(("es", "spanish")) else "en"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishvigia",
        description="Find and watch domains that impersonate your brand.",
    )
    parser.add_argument("--version", action="version", version=f"phishvigia {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument("--lang", choices=config.LANGUAGES, help="language: es or en")
        return command

    def with_config(command: argparse.ArgumentParser) -> None:
        command.add_argument("--config", type=Path, help="default: phishvigia.toml")

    init = add("init", "Create phishvigia.toml for a domain.")
    init.add_argument("domain")
    init.add_argument("--name", default="", help="brand name")

    for name, text in (
        ("scan", "Look for impersonating domains once."),
        ("watch", "Scan again and again, and alert about changes."),
    ):
        command = add(name, text)
        command.add_argument("domain", nargs="?", help="scan this domain without a config file")
        with_config(command)
        command.add_argument("--no-web", action="store_true", help="do not open any website")
        command.add_argument("--no-alerts", action="store_true", help="do not send alerts")
        if name == "watch":
            command.add_argument("--every", type=float, default=24, metavar="HOURS")

    takedown = add("takedown", "Draft an abuse report for a domain that was found.")
    takedown.add_argument("domain")
    with_config(takedown)
    test = add("test-alerts", "Send a test message through every configured channel.")
    with_config(test)
    sample = add("demo", "Write a sample report with fictional data.")
    sample.add_argument("--out", type=Path, default=Path("phishvigia-demo.html"))
    return parser


def _load(args: argparse.Namespace) -> config.Config:
    domain = args.domain if args.command in ("scan", "watch") else None
    if domain and args.config:
        raise config.ConfigError("use either a domain or --config, not both")
    path = args.config or DEFAULT_CONFIG
    if domain or (not args.config and args.command == "takedown" and not path.exists()):
        brands = [config.Brand(domain, "")] if domain else []
        settings = config.Config(brands, language=args.lang or _system_language())
    else:
        settings = config.load(path)
    if args.lang:
        settings.language = args.lang
    if getattr(args, "no_web", False):
        settings.use_web = False
    return settings


def _progress(t: Translator):
    if not sys.stderr.isatty():
        return lambda *_: None

    def show(stage: str, done: int, total: int) -> None:
        end = "\n" if done == total else ""
        print(f"\r{t('cli.progress.' + stage)}: {done}/{total}", end=end, file=sys.stderr)

    return show


def run_scan(
    settings: config.Config,
    t: Translator,
    *,
    services: engine.Services | None = None,
    channels: dict | None = None,
    today: date | None = None,
) -> int:
    """Scan every brand. One that fails does not stop the others."""
    services = services or engine.Services.real(settings)
    channels = channels or {}
    today = today or date.today()
    path = settings.data_dir / "state.json"
    data = state.load(path)
    code = 0
    for brand in settings.brands:
        saved = data["brands"].get(brand.domain, {"domains": {}, "pending": {}})
        try:
            result, records = engine.scan(
                brand, settings, saved["domains"], services, today, _progress(t)
            )
        except engine.ScanError:
            print(t("cli.dns_error", domain=brand.domain), file=sys.stderr)
            code = 1
            continue

        pending = saved["pending"]
        selected = alerts.select(result.events, settings.alert_min_level)
        for name in channels:
            pending[name] = pending.get(name, []) + selected
        data["brands"][brand.domain] = {
            "name": brand.name,
            "domains": records,
            "pending": pending,
        }
        # Saved before sending: if sending fails or is interrupted, nothing is lost.
        state.save(path, data)

        folder = settings.data_dir / brand.domain
        state.write_text(folder / "report.html", report.html(result, t))
        state.write_text(folder / "report.json", report.as_json(result))
        state.write_text(folder / "report.csv", "\ufeff" + report.as_csv(result))
        print(report.text(result, t))
        print("\n" + t("cli.report", path=folder / "report.html"))

        if channels:
            for name, error in alerts.deliver(pending, brand.name, channels, t):
                if error is None:
                    print(t("cli.sent", channel=name))
                else:
                    print(t("cli.unsent", channel=name, error=error), file=sys.stderr)
                    code = 1
            state.save(path, data)
        print()
    return code


def _watch(settings: config.Config, t: Translator, channels: dict, hours: float) -> int:
    while True:
        print(datetime.now().isoformat(" ", "minutes"))
        try:
            run_scan(settings, t, channels=channels)
        except (OSError, state.StateError) as exc:
            # A full disk or a lost connection today must not stop the watch tomorrow.
            print(f"phishvigia: {exc}", file=sys.stderr)
        print(t("cli.next", hours=f"{hours:g}"), flush=True)
        time.sleep(hours * 3600)


def _takedown(settings: config.Config, domain: str, t: Translator) -> int:
    name = normalize(domain.replace("[.]", "."))
    names = {b.domain: b.name for b in settings.brands}
    for official, saved in state.load(settings.data_dir / "state.json")["brands"].items():
        record = saved["domains"].get(name)
        if record and record["status"] == "active":
            brand_name = names.get(official, saved["name"])
            print(report.takedown(record, brand_name, official, t))
            return 0
    print(t("cli.not_found", domain=name), file=sys.stderr)
    return 1


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "init":
        language = args.lang or _system_language()
        t = Translator(language)
        brand = config.Brand(args.domain, args.name)
        try:
            with DEFAULT_CONFIG.open("x", encoding="utf-8") as file:
                file.write(config.render_template(brand, language))
        except FileExistsError:
            print(t("cli.exists", path=DEFAULT_CONFIG), file=sys.stderr)
            return 1
        print(t("cli.created", path=DEFAULT_CONFIG))
        return 0
    if args.command == "demo":
        t = Translator(args.lang or _system_language())
        state.write_text(args.out, report.html(demo.run(date.today()), t, demo=True))
        print(t("cli.report", path=args.out))
        return 0

    settings = _load(args)
    t = Translator(settings.language)
    if args.command == "takedown":
        return _takedown(settings, args.domain, t)
    if args.command == "test-alerts":
        channels = alerts.channels()
        if not channels:
            print(t("cli.no_channels"), file=sys.stderr)
            return 1
        code = 0
        for name, send in channels.items():
            try:
                send(t("alert.test", brand=settings.brands[0].name), "")
                print(t("cli.sent", channel=name))
            except alerts.AlertError as exc:
                print(f"{name}: {exc}", file=sys.stderr)
                code = 1
        return code

    channels = {} if args.no_alerts else alerts.channels()
    if args.command == "watch":
        if not 1 <= args.every <= 24 * 30:
            raise config.ConfigError("--every must be between 1 and 720 hours")
        return _watch(settings, t, channels, args.every)
    return run_scan(settings, t, channels=channels)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # Windows consoles often use an encoding without the characters of an IDN.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = _parser().parse_args(argv)
    try:
        return _dispatch(args)
    except (config.ConfigError, state.StateError, ValueError) as exc:
        print(f"phishvigia: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
