import json
from datetime import date

import dns.exception
import pytest

from phishvigia import (
    alerts,
    certs,
    config,
    dnscheck,
    names,
    newdomains,
    rdap,
    score,
    state,
    variants,
    webcheck,
)
from phishvigia.http import SourceError
from phishvigia.i18n import TEXTS, Translator

TODAY = date(2026, 12, 22)


def test_variants_cover_the_common_tricks():
    found = variants.generate("codegurex.com")
    assert found["c0degurex.com"] == "lookalike"
    assert found["coclegurex.com"] == "lookalike"
    assert found["codegrex.com"] == "typo"
    assert found["wwwcodegurex.com"] == "typo"
    assert found["codegurex-pagos.com"] == "keyword"
    assert found["codegurex.com.ec"] == "tld"
    assert found["code-gurex.com"] == "hyphen"
    assert names.label_to_ascii("codegúrex") + ".com" in found
    assert "codegurex.com" not in found
    for name in found:
        assert names.normalize(name) == name


def test_variants_of_a_spanish_name_and_a_compound_suffix():
    found = variants.generate("xn--pea-8ma.com.ec")
    assert found["pena.com.ec"] == "lookalike"
    assert "peñacom.ec".encode("idna").decode() in found


def test_whole_cyrillic_label():
    assert names.label_to_ascii("расе") + ".com" in variants.generate("pace.com")


@pytest.mark.parametrize(
    "bad", ["", "com", "a b.com", "-x.com", "x..com", "1.2.3.4", "x.com\n;", "x/y.com"]
)
def test_invalid_names(bad):
    with pytest.raises(ValueError):
        names.normalize(bad)


def test_registrable():
    assert names.registrable("a.b.marca.com.ec") == "marca.com.ec"
    assert names.registrable("marca.pages.dev") == "marca.pages.dev"
    assert names.registrable("marca.pages.dev", only_icann=True) == "pages.dev"


class FakeResolver:
    """name -> {type: records}; a missing name does not exist; an exception is raised."""

    def __init__(self, world):
        self.world = world

    def query(self, name, kind):
        entry = self.world.get(name)
        if isinstance(entry, Exception):
            raise entry
        if entry is None:
            return None
        value = entry.get(kind, [])
        if isinstance(value, Exception):
            raise value
        return value


def check(entry, name="marca.com"):
    return dnscheck.check(name, FakeResolver({name: entry}))


def test_dns_states():
    failure = dns.exception.Timeout()
    assert check(None).status == "absent"
    assert check(failure).status == "unknown"
    # A wildcard answer without NS is not a registration.
    assert check({"A": ["1.2.3.4"]}).status == "absent"
    assert check({"NS": ["ns.x.com"]}).status == "active"
    partial = check({"NS": ["ns.x.com"], "MX": failure})
    assert (partial.status, partial.complete) == ("active", False)
    assert check({"A": ["1.2.3.4"]}, "marca.com.evil.com").status == "active"
    assert check({"AAAA": failure}, "marca.com.evil.com").status == "unknown"


def test_certificates_are_grouped_and_hostile_names_dropped():
    rows = [
        {"name_value": "*.codegurex-premios.com\nwww.codegurex-premios.com", "common_name": None},
        {"name_value": "www.codegurex.com.evil.com"},
        {"name_value": "<script>codegurex.com"},
        {"name_value": "codegurex@mail.com"},
        "junk",
    ]
    assert certs.search("codegurex", fetch=lambda *_a, **_k: rows) == {
        "codegurex-premios.com": "certificate",
        "codegurex.com.evil.com": "subdomain",
    }


def test_certificates_retry_then_fail():
    calls = []

    def fetch(*_a, **_k):
        calls.append(1)
        raise SourceError("HTTP 502", 502)

    with pytest.raises(SourceError):
        certs.search("codegurex", fetch=fetch, sleep=lambda _s: None)
    assert len(calls) == 3


RDAP = {
    "events": [{"eventAction": "registration", "eventDate": "2026-12-18T23:30:00-05:00"}],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Registrar SA"]]],
            "entities": [
                {
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [["email", {}, "text", "abuse@r.com"]]],
                }
            ],
        }
    ],
}


def test_rdap_parse():
    assert rdap.parse(RDAP) == rdap.Registration("2026-12-19", "Registrar SA", "abuse@r.com")


@pytest.mark.parametrize(
    "junk",
    [{}, {"events": 3, "entities": "x"}, {"events": [None], "entities": [{"roles": 1}]},
     {"entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "a@b.com\nBcc: x@y.com"]]]}]}],
)  # fmt: skip
def test_rdap_junk(junk):
    assert rdap.parse(junk) == rdap.Registration()


def test_rdap_picks_the_registry_server():
    seen = []

    def fetch(url, **_k):
        seen.append(url)
        if url == rdap.BOOTSTRAP:
            return {"services": [[["com"], ["https://rdap.com.test/v1/"]]]}
        return RDAP

    client = rdap.Client(fetch)
    assert client.lookup("marca.com").registrar == "Registrar SA"
    assert client.lookup("marca.ec") is None
    assert seen == [rdap.BOOTSTRAP, "https://rdap.com.test/v1/domain/marca.com"]


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1",
     "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "224.0.0.1"],
)  # fmt: skip
def test_private_addresses_are_refused(address):
    assert not webcheck.is_public(address)


def test_public_addresses():
    assert webcheck.is_public("1.1.1.1")
    assert webcheck.is_public("2606:4700:4700::1111")


def test_web_never_connects_to_a_private_address(monkeypatch):
    monkeypatch.setattr(webcheck.socket, "getaddrinfo", lambda *_a, **_k: [
        (2, 1, 6, "", ("1.1.1.1", 443)), (2, 1, 6, "", ("169.254.169.254", 443))])  # fmt: skip
    monkeypatch.setattr(
        webcheck.socket, "create_connection", lambda *_a, **_k: pytest.fail("connected")
    )
    with pytest.raises(webcheck.WebError):
        webcheck.fetch("evil.com")


@pytest.mark.parametrize(
    "to", ["file:///etc/passwd", "http://x.com:22/", "https://[bad", "gopher://x/"]
)
def test_web_refuses_odd_redirects(monkeypatch, to):
    monkeypatch.setattr(webcheck, "_get", lambda *_a: (302, to, b""))
    with pytest.raises(webcheck.WebError):
        webcheck.fetch("evil.com")


def test_web_follows_redirects(monkeypatch):
    pages = {"evil.com": (302, "https://marca.com/x y?a=1", b""), "marca.com": (200, None, b"hola")}
    monkeypatch.setattr(webcheck, "_get", lambda _s, host, _t, _d: pages[host])
    assert webcheck.fetch("evil.com") == (200, "marca.com", "hola")


def test_page_analysis():
    html = "<title>Marca\x1b[31m &amp; Co\n</title><p>MARCA</p><input name=p type='password'>"
    result = webcheck.analyze(200, "x.com", html, "x.com", ["marca"])
    assert result.title == "Marca[31m & Co"
    assert result.login_form and result.mentions_brand

    parked = "<p>marca-login.com is here. This domain is for sale</p><script>var marca</script>"
    result = webcheck.analyze(200, "marca-login.com", parked, "marca-login.com", ["marca"])
    assert result.parked and not result.mentions_brand and not result.login_form


def finding(**values):
    return {"kind": "typo", "created": None, "mx": [], "web": None} | values


def web(**values):
    base = {"status": 200, "to_official": False, "parked": False, "login_form": False,
            "mentions_brand": False}  # fmt: skip
    return base | values


def test_score():
    assert score.score(finding(), TODAY)[:2] == (20, "low")
    points, level, reasons = score.score(
        finding(created="2026-12-20", mx=["m"], web=web(login_form=True)), TODAY
    )
    assert (points, level) == (95, "high")
    assert sum(p for _, p in reasons) == points
    assert score.score(finding(created="2010-01-01", web=web(parked=True)), TODAY)[1] == "low"


def test_config(tmp_path):
    path = tmp_path / "phishvigia.toml"
    brand = config.Brand("www.Marca.com.ec", 'Mi "Marca"')
    path.write_text(config.render_template(brand, "es"), encoding="utf-8")
    loaded = config.load(path)
    assert loaded.brands[0].domain == "marca.com.ec"
    assert loaded.brands[0].name == 'Mi "Marca"'
    assert loaded.brands[0].keywords == ["marca"]
    assert loaded.data_dir == tmp_path / "phishvigia-data"


@pytest.mark.parametrize(
    "text",
    ["", "x = 1", "[[brand]]\nname='x'", "[[brand]]\ndomain='com'", "[[brand]]\ndomain='x.com'\nkeyword=['x']",
     "[[brand]]\ndomain='x.com'\nowned='y.com'", "[general]\nlanguage='fr'\n[[brand]]\ndomain='x.com'",
     "[checks]\nweb='no'\n[[brand]]\ndomain='x.com'", "[[brand]]\ndomain='x.com'\n[[brand]]\ndomain='x.com'"],
)  # fmt: skip
def test_config_mistakes(tmp_path, text):
    path = tmp_path / "c.toml"
    path.write_text(text)
    with pytest.raises(config.ConfigError):
        config.load(path)


def test_owned_does_not_match_by_ending():
    brand = config.Brand("marca.com", "")
    assert brand.is_owned("shop.marca.com")
    assert not brand.is_owned("lamarca.com")


def test_damaged_state_is_not_replaced(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{")
    with pytest.raises(state.StateError):
        state.load(path)
    assert path.read_text() == "{"


def test_languages_have_the_same_texts():
    assert TEXTS["es"].keys() == TEXTS["en"].keys()
    es = Translator("es")
    for code in score.BASE:
        assert es.reason(code)


def test_alert_channels():
    assert alerts.channels({}) == {}
    with pytest.raises(config.ConfigError):
        alerts.channels({"PHISHVIGIA_TELEGRAM_TOKEN": "x"})
    with pytest.raises(config.ConfigError):
        alerts.channels({"PHISHVIGIA_WEBHOOK_URL": "http://x"})


def test_alert_errors_do_not_leak_the_token(monkeypatch):
    def fail(request, **_k):
        raise ValueError(f"bad url {request.full_url}")

    monkeypatch.setattr(alerts.urllib.request, "urlopen", fail)
    send = alerts.channels(
        {"PHISHVIGIA_TELEGRAM_TOKEN": "SECRET", "PHISHVIGIA_TELEGRAM_CHAT": "1"}
    )["telegram"]
    with pytest.raises(alerts.AlertError) as error:
        send("a", "b")
    assert "SECRET" not in str(error.value)
    assert error.value.__suppress_context__


def test_webhook_payloads(monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "_post", lambda url, payload: sent.append(payload))
    alerts._webhook("https://discord.com/api/webhooks/1/x")("t", "b")
    alerts._webhook("https://hooks.slack.com/services/x")("t", "b")
    assert sent[0]["allowed_mentions"] == {"parse": []}
    assert sent[1] == {"text": "t\n\nb"}
    json.dumps(sent)


def test_empty_certificate_answer_is_a_failure_when_results_must_exist():
    # crt.sh answers [] to searches it does not support.
    options = {"fetch": lambda *_a, **_k: [], "sleep": lambda _s: None}
    assert certs.search("otramarca", **options) == {}
    with pytest.raises(SourceError):
        certs.search("codegurex", expect_results=True, **options)


ACCENTED = names.label_to_ascii("codegúrex-pagos") + ".com"
FEED = f"""# Last modified: 21 Dec 2026 06:43 UTC
# Number of entries: 5
mi-codegurex-premios.shop
{ACCENTED}
c0degurex.com
unrelated.com
www.codegurex-sorteo.com.ec
"""


def test_new_domains():
    result = newdomains.match(FEED.splitlines(), ["codegurex"], {"c0degurex.com"}, TODAY)
    assert set(result.names) == {
        "mi-codegurex-premios.shop",
        ACCENTED,
        "c0degurex.com",
        "codegurex-sorteo.com.ec",
    }
    assert result.problem == ""


def test_new_domains_list_cut_or_old():
    lines = FEED.splitlines()
    assert newdomains.match(lines[:4], ["codegurex"], (), TODAY).problem == "2/5"
    assert newdomains.match(lines, ["codegurex"], (), date(2027, 1, 5)).problem == "2026-12-21"
    with pytest.raises(SourceError):
        newdomains.Feed(lambda _url, _file: None).search(["codegurex"], (), TODAY)
