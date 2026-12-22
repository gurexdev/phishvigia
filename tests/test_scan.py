import csv
import io
import json
from datetime import date, timedelta

import dns.exception
import pytest

from phishvigia import alerts, cli, demo, engine, report, state
from phishvigia.config import Brand, Config
from phishvigia.http import SourceError
from phishvigia.i18n import Translator
from phishvigia.newdomains import Matches
from phishvigia.rdap import Registration
from phishvigia.webcheck import WebError, WebResult
from test_units import FakeResolver

DAY = date(2026, 12, 22)
LIVE = {"NS": ["ns.x.com"], "A": ["1.2.3.4"]}
FAKE = "c0degurex.com"


class World:
    def __init__(self):
        self.dns = {"codegurex.com": LIVE}
        self.certs = {}
        self.pages = {}
        self.rdap_error = False
        self.new = Matches()

    def search(self, _keywords, _known, _today):
        if isinstance(self.new, Exception):
            raise self.new
        return self.new

    def lookup(self, _domain):
        if self.rdap_error:
            raise SourceError("HTTP 429", 429)
        return Registration("2026-12-20", "R", "abuse@r.com")

    def search_certificates(self, _keyword, **_options):
        if isinstance(self.certs, Exception):
            raise self.certs
        return self.certs

    def inspect(self, host, _keywords):
        if host not in self.pages:
            raise WebError("down")
        return self.pages[host]

    @property
    def services(self):
        return engine.Services(
            FakeResolver(self.dns), self.search_certificates, self, self, self.inspect
        )


@pytest.fixture
def world():
    return World()


def scan(world, known=None, day=DAY, **brand):
    brand = Brand("codegurex.com", "CodeGurex", **brand)
    return engine.scan(brand, Config([brand]), known or {}, world.services, day)


def events(result):
    return [(e["domain"], e["event"]) for e in result.events]


def test_life_of_a_domain(world):
    result, known = scan(world)
    assert (result.findings, result.events) == ([], [])

    world.dns[FAKE] = LIVE
    result, known = scan(world, known)
    assert events(result) == [(FAKE, "new")]
    assert result.findings[0]["registrar"] == "R"

    result, known = scan(world, known)
    assert result.events == []

    world.dns[FAKE] = LIVE | {"MX": ["m.x.com"]}
    world.pages[FAKE] = WebResult(200, FAKE, "Login", login_form=True)
    result, known = scan(world, known, DAY + timedelta(days=1))
    assert {e for _, e in events(result)} >= {"mail_enabled", "login_appeared"}
    assert result.findings[0]["first_seen"] == DAY.isoformat()

    # The site goes down and comes back: no repeated news.
    page = world.pages.pop(FAKE)
    _, known = scan(world, known)
    world.pages[FAKE] = page
    result, known = scan(world, known)
    assert result.events == []

    del world.dns[FAKE]
    result, known = scan(world, known)
    assert events(result) == [(FAKE, "gone")]
    result, known = scan(world, known)
    assert result.events == []

    world.dns[FAKE] = LIVE
    result, known = scan(world, known)
    assert events(result) == [(FAKE, "new")]


def test_a_dns_failure_is_not_a_disappearance(world):
    world.dns[FAKE] = LIVE
    _, known = scan(world)
    world.dns[FAKE] = dns.exception.Timeout()
    result, after = scan(world, known)
    assert result.events == []
    assert after == known
    assert result.unchecked == 1
    assert result.sources["dns"] == ["partial", "1"]
    assert report.is_incomplete(result)


def test_no_connection_is_an_error_not_a_clean_result(world):
    world.dns = {"codegurex.com": dns.exception.Timeout()}
    with pytest.raises(engine.ScanError):
        scan(world)


def test_names_from_certificates_stay_watched(world):
    name = "codegurex-gran-sorteo-2026.com"
    world.certs = {name: "certificate"}
    world.dns[name] = LIVE
    _, known = scan(world)
    world.certs = SourceError("HTTP 502")
    result, _ = scan(world, known)
    assert [f["domain"] for f in result.findings] == [name]
    assert result.sources["certificates"] == ["failed", "HTTP 502"]


def test_owned_and_ignored_are_left_out(world):
    world.dns |= {"codegurex.ec": LIVE, "codegurex.net": LIVE}
    result, _ = scan(world, owned=["codegurex.ec"], ignore=["codegurex.net"])
    assert result.findings == []


def test_short_brand_skips_certificates(world):
    world.dns["sol.com"] = LIVE
    brand = Brand("sol.com", "")
    result, _ = engine.scan(brand, Config([brand]), {}, world.services, DAY)
    assert result.sources["certificates"][0] == "skipped"


def test_rdap_failure_is_reported_and_retried(world):
    world.dns[FAKE] = LIVE
    world.rdap_error = True
    result, known = scan(world)
    assert result.sources["rdap"][0] == "failed"
    world.rdap_error = False
    result, _ = scan(world, known)
    assert result.findings[0]["created"] == "2026-12-20"


@pytest.mark.parametrize("language", ["es", "en"])
def test_report_escapes_hostile_titles(world, language):
    world.dns[FAKE] = LIVE
    world.pages[FAKE] = WebResult(200, FAKE, "<img src=x onerror=alert(1)>")
    result, _ = scan(world)
    page = report.html(result, Translator(language))
    assert "<img" not in page
    assert "c0degurex[.]com" in page and FAKE not in page


def test_csv_neutralizes_formulas(world):
    world.dns[FAKE] = LIVE
    world.pages[FAKE] = WebResult(200, FAKE, "=HYPERLINK(1)")
    rows = list(csv.DictReader(io.StringIO(report.as_csv(scan(world)[0]))))
    assert rows[0]["page_title"] == "'=HYPERLINK(1)"


def test_failed_alerts_are_sent_later(world, tmp_path, capsys):
    settings = Config([Brand("codegurex.com", "CodeGurex")], data_dir=tmp_path)
    world.dns[FAKE] = LIVE
    sent, broken = [], [True]

    def send(title, body):
        if broken[0]:
            raise alerts.AlertError("HTTP 500")
        sent.append((title, body))

    def run():
        return cli.run_scan(
            settings,
            Translator("es"),
            services=world.services,
            channels={"webhook": send},
            today=DAY,
        )

    assert run() == 1
    broken[0] = False
    assert run() == 0
    assert run() == 0
    assert len(sent) == 1
    assert "c0degurex[.]com: Dominio nuevo" in sent[0][1]
    data = json.loads((tmp_path / "codegurex.com" / "report.json").read_text(encoding="utf-8"))
    assert data["findings"][0]["domain"] == FAKE

    capsys.readouterr()
    assert cli._takedown(settings, "c0degurex[.]com", Translator("es")) == 0
    out = capsys.readouterr().out
    assert "abuse@r.com" in out and "Registrado hace 30 días o menos" in out


def test_one_broken_brand_does_not_stop_the_rest(world, tmp_path):
    settings = Config([Brand("nope.com", ""), Brand("codegurex.com", "")], data_dir=tmp_path)
    assert cli.run_scan(settings, Translator("en"), services=world.services, today=DAY) == 1
    assert list(state.load(tmp_path / "state.json")["brands"]) == ["codegurex.com"]


def test_long_alert_is_shortened():
    many = [{"domain": f"x{i}.com", "event": "new", "level": "high"} for i in range(20)]
    title, body = alerts.message("M", many, Translator("en"))
    assert "20" in title and body.endswith("and 5 more in the report")
    assert alerts.select(many + [many[0] | {"level": "low"}], "medium") == many


def test_demo_shows_every_level():
    assert {f["level"] for f in demo.run(DAY).findings} == {"high", "medium", "low"}


def test_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init", "marca.com", "--lang", "es"]) == 0
    assert cli.main(["init", "marca.com"]) == 1
    assert cli.main(["demo", "--lang", "es"]) == 0
    assert "ficticios" in (tmp_path / "phishvigia-demo.html").read_text(encoding="utf-8")
    assert cli.main(["takedown", "x.com"]) == 1
    assert cli.main(["scan", "not a domain"]) == 2
    assert cli.main(["scan", "--config", "missing.toml"]) == 2
    capsys.readouterr()


def test_new_domains_are_found_and_count_as_recent(world):
    name = "mi-codegurex-premios.ec"
    world.new = Matches([name])
    world.dns[name] = LIVE
    world.lookup = lambda _domain: None
    result, known = scan(world)
    assert result.findings[0]["kind"] == "recent"
    assert ["age_30d", 30] in result.findings[0]["reasons"]

    world.new = SourceError("HTTP 500")
    result, _ = scan(world, known, DAY + timedelta(days=60))
    assert result.sources["new_domains"] == ["failed", "HTTP 500"]
    assert ["age_180d", 15] in result.findings[0]["reasons"]
