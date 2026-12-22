"""Configuration file and alert credentials."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .names import normalize, registrable, split_registrable, to_unicode

LANGUAGES = ("es", "en")
LEVELS = ("low", "medium", "high")


class ConfigError(Exception):
    """The configuration has a mistake the user can fix."""


@dataclass
class Brand:
    domain: str
    name: str
    keywords: list[str] = field(default_factory=list)
    owned: list[str] = field(default_factory=list)
    ignore: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        try:
            self.domain = normalize(self.domain)
            label, _ = split_registrable(self.domain)
            self.domain = registrable(self.domain) or self.domain
            self.owned = [normalize(x) for x in self.owned]
            self.ignore = [normalize(x) for x in self.ignore]
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        self.name = self.name or to_unicode(label)
        self.keywords = [k.strip().lower() for k in self.keywords if k.strip()] or [
            to_unicode(label)
        ]

    def is_owned(self, host: str) -> bool:
        return _covered(host, [self.domain, *self.owned])

    def is_ignored(self, host: str) -> bool:
        return _covered(host, self.ignore)


def _covered(host: str, domains: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


@dataclass
class Config:
    brands: list[Brand]
    language: str = "es"
    data_dir: Path = Path("phishvigia-data")
    alert_min_level: str = "medium"
    nameservers: list[str] = field(default_factory=list)
    use_ct: bool = True
    use_new: bool = True
    use_rdap: bool = True
    use_web: bool = True


def _table(value: object, where: str, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"[{where}] must be a table")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ConfigError(f"unknown option in [{where}]: {', '.join(unknown)}")
    return value


def _get(table: dict, key: str, kind: type, default):
    value = table.get(key, default)
    ok = isinstance(value, kind)
    if ok and kind is list:
        ok = all(isinstance(item, str) for item in value)
    if not ok:
        wanted = (
            "a list of texts"
            if kind is list
            else {"str": "a text", "bool": "true or false"}[kind.__name__]
        )
        raise ConfigError(f"option {key!r} must be {wanted}")
    return value


def load(path: Path) -> Config:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from exc

    _table(raw, "top level", {"general", "checks", "brand"})
    general = _table(raw.get("general", {}), "general", {"language", "data_dir", "alert_min_level"})
    checks = _table(
        raw.get("checks", {}),
        "checks",
        {"certificates", "new_domains", "rdap", "web", "nameservers"},
    )
    entries = raw.get("brand", [])
    if not isinstance(entries, list) or not entries:
        raise ConfigError("add at least one [[brand]] section")

    brands = []
    for entry in entries:
        _table(entry, "[brand]", {"domain", "name", "keywords", "owned", "ignore"})
        if "domain" not in entry:
            raise ConfigError("every [[brand]] needs a domain")
        brands.append(
            Brand(
                domain=_get(entry, "domain", str, ""),
                name=_get(entry, "name", str, ""),
                keywords=_get(entry, "keywords", list, []),
                owned=_get(entry, "owned", list, []),
                ignore=_get(entry, "ignore", list, []),
            )
        )
    if len({b.domain for b in brands}) != len(brands):
        raise ConfigError("the same domain appears in two [[brand]] sections")

    config = Config(
        brands=brands,
        language=_get(general, "language", str, "es"),
        # Relative to the file, so that a scheduled task works from any folder.
        data_dir=path.parent / _get(general, "data_dir", str, "phishvigia-data"),
        alert_min_level=_get(general, "alert_min_level", str, "medium"),
        nameservers=_get(checks, "nameservers", list, []),
        use_ct=_get(checks, "certificates", bool, True),
        use_new=_get(checks, "new_domains", bool, True),
        use_rdap=_get(checks, "rdap", bool, True),
        use_web=_get(checks, "web", bool, True),
    )
    if config.language not in LANGUAGES:
        raise ConfigError("language must be 'es' or 'en'")
    if config.alert_min_level not in LEVELS:
        raise ConfigError("alert_min_level must be 'low', 'medium' or 'high'")
    return config


TEMPLATE = """\
# PhishVigia

[general]
language = "{language}"           # "es" | "en"
alert_min_level = "medium"  # "low" | "medium" | "high"
data_dir = "phishvigia-data"

[checks]
certificates = true   # crt.sh, public certificate logs
new_domains = true    # list of domains registered this week, about 55 MB per scan
rdap = true           # registration date and registrar
web = true            # opens the home page of each suspicious domain
# nameservers = ["9.9.9.9", "1.1.1.1"]

[[brand]]
domain = "{domain}"
name = {name}
keywords = [{keyword}]
owned = []            # other domains of yours / otros dominios tuyos
ignore = []           # reviewed, not a threat / revisados, no son amenaza
"""


def render_template(brand: Brand, language: str) -> str:
    import json

    # JSON strings are valid TOML basic strings, so quotes in a name stay safe.
    return TEMPLATE.format(
        language=language,
        domain=brand.domain,
        name=json.dumps(brand.name, ensure_ascii=False),
        keyword=json.dumps(brand.keywords[0], ensure_ascii=False),
    )
