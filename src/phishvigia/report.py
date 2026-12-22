"""Reports: one HTML page for people, JSON and CSV for other programs."""

from __future__ import annotations

import csv
import io
import json
from html import escape

from . import __version__
from .engine import Scan, label
from .i18n import Translator
from .names import to_unicode

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#14202e;--soft:#566272;--line:#dde2e8;
--high:#b3261e;--medium:#8a5300;--low:#2b6a4a;--high-bg:#fbe9e7;--medium-bg:#fdf1dc;--low-bg:#e5f3eb}
@media(prefers-color-scheme:dark){:root{--bg:#0f151c;--card:#18212b;--ink:#e8edf2;--soft:#a3afbd;
--line:#2c3845;--high:#ff9d94;--medium:#f3c06b;--low:#86d1a8;--high-bg:#42201d;--medium-bg:#3b2c12;
--low-bg:#17352a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:40px 20px 56px}
h1{font-size:1.8rem;line-height:1.2;margin:0 0 6px;text-wrap:balance}
h2{font-size:1.15rem;margin:36px 0 12px}p{margin:0 0 10px}.soft{color:var(--soft)}
.totals{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:24px 0 0}
.total{border-radius:10px;padding:14px 16px}.total b{display:block;font-size:2rem;line-height:1.1}
.high{color:var(--high);background:var(--high-bg)}.medium{color:var(--medium);
background:var(--medium-bg)}.low{color:var(--low);background:var(--low-bg)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:16px 18px;margin:0 0 12px}
.head{display:flex;flex-wrap:wrap;gap:8px 12px;align-items:center;justify-content:space-between}
.name{font:600 1.05rem ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.tag{border-radius:6px;padding:2px 10px;font-size:.875rem;font-weight:600;white-space:nowrap}
ul{margin:10px 0 0;padding-left:20px}dl{display:grid;grid-template-columns:auto 1fr;
gap:2px 14px;margin:12px 0 0;font-size:.9rem}dt{color:var(--soft)}
dd{margin:0;overflow-wrap:anywhere}
.note{border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin:16px 0 0}
footer{margin-top:36px;font-size:.875rem;color:var(--soft)}
@media(max-width:520px){.total{padding:12px}.total b{font-size:1.6rem}}
"""

LEVELS = ("high", "medium", "low")


def _points(value: int) -> str:
    return f"+{value}" if value > 0 else f"−{abs(value)}"


def is_incomplete(scan: Scan) -> bool:
    return any(status in ("partial", "failed") for status, _ in scan.sources.values())


def html(scan: Scan, t: Translator, *, demo: bool = False) -> str:
    # Everything interpolated below comes from outside: always through escape().
    title = escape(t("title", brand=scan.brand.name))
    totals = "".join(
        f'<div class="total {level}"><b>{sum(f["level"] == level for f in scan.findings)}</b>'
        f"{escape(t('level.' + level))}</div>"
        for level in LEVELS
    )
    notes = ""
    if demo:
        notes += f'<p class="note"><b>{escape(t("demo"))}</b></p>'
    if is_incomplete(scan):
        notes += f'<p class="note"><b>{escape(t("incomplete"))}</b></p>'

    news = "".join(
        f"<li><b>{escape(label(e['domain']))}</b>: {escape(t('event.' + e['event']))}</li>"
        for e in scan.events
    )
    news = f"<ul>{news}</ul>" if news else f"<p>{escape(t('news.none'))}</p>"
    cards = "".join(_card(f, t) for f in scan.findings) or f"<p>{escape(t('summary.none'))}</p>"
    advice = "".join(f"<li>{escape(t(f'advice.{i}'))}</li>" for i in range(1, 5))
    sources = "".join(
        f"<dt>{escape(t('source.' + name))}</dt>"
        f"<dd>{escape(t('status.' + status))}{escape(f' ({detail})' if detail else '')}</dd>"
        for name, (status, detail) in sorted(scan.sources.items())
    )
    checked = escape(t("summary.checked", n=scan.checked, day=scan.day.isoformat()))
    return f"""<!doctype html>
<html lang="{t.language}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{title}</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<h1>{title}</h1>
<p class="soft">{escape(to_unicode(scan.brand.domain))}. {checked}</p>
<div class="totals">{totals}</div>
{notes}
<h2>{escape(t("news"))}</h2>
{news}
<h2>{escape(t("found"))}</h2>
{cards}
<h2>{escape(t("advice"))}</h2>
<ol>{advice}</ol>
<h2>{escape(t("sources"))}</h2>
<dl>{sources}</dl>
<footer><p>{escape(t("disclaimer"))}</p><p>PhishVigia {__version__}</p></footer>
</main>
</body>
</html>
"""


def _card(finding: dict, t: Translator) -> str:
    level = finding["level"]
    reasons = "".join(
        f"<li>{escape(t.reason(code))} <span class='soft'>({_points(points)})</span></li>"
        for code, points in finding["reasons"]
    )
    facts = [
        (t("created"), finding["created"] or t("unknown")),
        (t("registrar"), finding["registrar"] or t("unknown")),
        (t("first_seen"), finding["first_seen"]),
    ]
    if finding["web"] and finding["web"]["title"]:
        facts.append((t("page_title"), finding["web"]["title"]))
    rows = "".join(f"<dt>{escape(k)}</dt><dd>{escape(v)}</dd>" for k, v in facts)
    return (
        f'<section class="card"><div class="head"><span class="name">'
        f"{escape(label(finding['domain']))}</span>"
        f'<span class="tag {level}">{escape(t("level." + level))}, {finding["score"]}/100</span>'
        f"</div><ul>{reasons}</ul><dl>{rows}</dl></section>\n"
    )


def as_json(scan: Scan) -> str:
    return (
        json.dumps(
            {
                "tool": f"phishvigia {__version__}",
                "brand": scan.brand.domain,
                "date": scan.day.isoformat(),
                "checked": scan.checked,
                "unchecked": scan.unchecked,
                "complete": not is_incomplete(scan),
                "sources": {k: {"status": s, "detail": d} for k, (s, d) in scan.sources.items()},
                "events": scan.events,
                "findings": [
                    {k: v for k, v in f.items() if k not in ("told", "peak")} for f in scan.findings
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    # Spreadsheets run cells that start like a formula, and page titles are hostile input.
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def as_csv(scan: Scan) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        ["domain", "unicode", "level", "score", "technique", "created", "registrar", "mail",
         "login_form", "page_title", "first_seen"]
    )  # fmt: skip
    for f in scan.findings:
        web = f["web"] or {}
        row = [
            f["domain"], to_unicode(f["domain"]), f["level"], f["score"], f["kind"], f["created"],
            f["registrar"], bool(f["mx"]), bool(web.get("login_form")), web.get("title"),
            f["first_seen"],
        ]  # fmt: skip
        writer.writerow([_cell(v) for v in row])
    return out.getvalue()


def text(scan: Scan, t: Translator) -> str:
    """Short summary for the terminal."""
    lines = [t("title", brand=scan.brand.name)]
    lines.append(t("summary.checked", n=scan.checked, day=scan.day.isoformat()))
    if is_incomplete(scan):
        lines.append(t("incomplete"))
        lines += [
            f"  {t('source.' + name)}: {t('status.' + status)} {f'({detail})' if detail else ''}"
            for name, (status, detail) in sorted(scan.sources.items())
            if status in ("partial", "failed")
        ]
    lines.append("")
    if not scan.findings:
        lines.append(t("summary.none"))
    new = {e["domain"] for e in scan.events if e["event"] == "new"}
    for f in scan.findings:
        mark = "*" if f["domain"] in new else " "
        lines.append(f"{mark} {f['score']:>3}  {t('level.' + f['level']):<13} {label(f['domain'])}")
        lines.append("       " + "; ".join(t.reason(code) for code, _ in f["reasons"]))
    return "\n".join(lines)


def takedown(finding: dict, brand_name: str, official: str, t: Translator) -> str:
    email = finding.get("abuse_email")
    facts = "\n".join(
        # Only what counts against the domain belongs in a complaint.
        f"- {t.reason(code)}"
        for code, points in finding["reasons"]
        if points > 0
    )
    return "\n\n".join(
        [
            t("takedown.to", email=email) if email else t("takedown.nomail"),
            t("takedown.review"),
            t("takedown.subject", domain=finding["domain"], brand=brand_name),
            t(
                "takedown.body",
                brand=brand_name,
                official=official,
                domain=finding["domain"],
                day=finding["last_seen"],
                facts=facts,
            ),
        ]
    )
