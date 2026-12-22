"""Explainable risk score: every point comes with the reason that added it."""

from __future__ import annotations

from datetime import date

BASE = {
    "lookalike": 30, "subdomain": 30, "keyword": 25, "certificate": 25, "recent": 25, "typo": 20,
    "hyphen": 20, "tld": 15, "bitflip": 10,
}  # fmt: skip
HIGH, MEDIUM = 60, 35


def score(finding: dict, today: date) -> tuple[int, str, list[list]]:
    """Return points (0-100), level and [[reason code, points], ...]."""
    reasons: list[list] = [[finding["kind"], BASE[finding["kind"]]]]

    # Without a public registration date, the day it appeared in the list of new domains.
    since = finding.get("created") or finding.get("listed")
    if since:
        age = (today - date.fromisoformat(since)).days
        if age <= 30:
            reasons.append(["age_30d", 30])
        elif age <= 180:
            reasons.append(["age_180d", 15])
        elif age >= 5 * 365:
            reasons.append(["age_old", -15])
    if finding.get("mx"):
        reasons.append(["mail", 15])
    web = finding.get("web")
    if web:
        if web["to_official"]:
            reasons.append(["to_official", -10])
        else:
            if web["parked"]:
                reasons.append(["parked", -10])
            elif 200 <= web["status"] < 300:
                reasons.append(["web", 5])
            if web["login_form"]:
                reasons.append(["login_form", 25])
            if web["mentions_brand"] and not web["parked"]:
                reasons.append(["mentions_brand", 20])

    total = max(0, min(100, sum(points for _, points in reasons)))
    level = "high" if total >= HIGH else "medium" if total >= MEDIUM else "low"
    return total, level, reasons
