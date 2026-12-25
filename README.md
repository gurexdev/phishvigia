# PhishVigia

**English** | [Español](README.es.md)

PhishVigia finds domains that impersonate your brand, keeps watching them, and alerts you when a
new one appears or a known one becomes more dangerous. It explains every result in plain Spanish
or English, so the person running the business can understand it.

![Demo report with fictional data](docs/report-en.png)

> Version 0.1, alpha. It works, but options may still change.

## Try it

You need Python 3.11 or later.

```bash
pip install git+https://github.com/gurexdev/phishvigia
phishvigia demo                   # sample report, works offline
phishvigia scan yourcompany.com   # real scan
```

The report is written to `phishvigia-data/yourcompany.com/report.html`, next to JSON and CSV
versions.

## How it works

```mermaid
flowchart LR
    A[Your domain] --> B[Generate imitations<br>similar letters, typos,<br>words, endings]
    A --> C[Search for your brand in<br>public certificates and<br>new domains this week]
    B --> D[Does it exist?<br>DNS]
    C --> D
    D --> E[Since when?<br>RDAP]
    E --> F[What does it show?<br>Web]
    F --> G[Score<br>with reasons]
    G --> H[Report]
    G --> I[Alert when<br>something changes]
```

The score goes from 0 to 100 and always shows what raised or lowered it. It is a reason to look
closer, not proof of fraud: a similar domain can belong to a legitimate company.

## Continuous monitoring

```bash
phishvigia init yourcompany.com --name "Your Company"   # creates phishvigia.toml
phishvigia watch --every 24
```

You can also run `phishvigia scan` from cron, Windows Task Scheduler or
[GitHub Actions](examples/github-actions.yml), which needs no server. Use a **private** repository
for that, because it stores your results.

### Alerts

Environment variables turn them on. Check that they arrive with `phishvigia test-alerts`.

| Channel | Variables |
|---|---|
| Telegram | `PHISHVIGIA_TELEGRAM_TOKEN`, `PHISHVIGIA_TELEGRAM_CHAT` |
| Slack, Discord or compatible | `PHISHVIGIA_WEBHOOK_URL` |
| Email | `PHISHVIGIA_SMTP_HOST`, `PHISHVIGIA_EMAIL_TO` and, if needed, `PHISHVIGIA_SMTP_PORT` (587), `PHISHVIGIA_SMTP_USER`, `PHISHVIGIA_SMTP_PASSWORD`, `PHISHVIGIA_EMAIL_FROM` |

An alert that could not be sent is retried on the next scan.

### Reporting a domain

```bash
phishvigia takedown fake-domain.com
```

This drafts the complaint and shows the registrar's abuse address when it is public. It sends
nothing: you review it and send it yourself.

## Configuration

`phishvigia init` creates a commented `phishvigia.toml`. The most useful options:

- `owned`: other domains of yours.
- `ignore`: domains you reviewed and found legitimate.
- `keywords`: other names of your brand to search in certificates and new domains (5 letters or more).
- `alert_min_level`: the lowest level that triggers an alert.

## Limits

- It does not find everything. The list of new domains covers the last 7 days, and crt.sh only
  finds names that start with your brand. An older domain such as `my-yourbrand.shop` may be
  missed on the first scan, which is why daily monitoring matters.
- Each scan downloads about 55 MB for the list of new domains. `new_domains = false` turns it off.
- crt.sh is a free service that sometimes does not answer. When a source fails, the report says
  the result is incomplete.
- Many country registries, several in Latin America among them, do not publish registration dates
  over RDAP.
- It does not run JavaScript, so it misses forms that a page creates after loading.

## Privacy and safety

- No account, no server of ours, no telemetry.
- It queries your DNS server, crt.sh, GitHub, IANA and the domain registries. To check a website it makes
  one normal visit, which leaves your IP address there. `--no-web` prevents that.
- It treats those sites as hostile: it runs none of their code, submits no data and never connects
  to internal addresses.

Use it to protect brands that are yours or that you are authorized to protect.

## Other tools

[dnstwist](https://github.com/elceef/dnstwist) generates more variants and compares how websites
look. [openSquat](https://github.com/atenreiro/opensquat) scans daily lists of new domains.
PhishVigia focuses on continuous monitoring and on reports that non-technical people understand.
Its code is its own and copies neither of them.

## Data

The list of new domains comes from [hagezi/nrd](https://github.com/hagezi/nrd) (GPL-3.0), based on
data from Stamus Labs. It is downloaded when used and is not part of this repository. Certificates
come from [crt.sh](https://crt.sh), by Sectigo.

## Suggestions

Read [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in
[SECURITY.md](SECURITY.md).

## License

© 2026 CodeGurex. **All rights reserved.** You may download and use it free of charge, unmodified.
You may not modify, copy or redistribute it without written permission. Read the
[full license](LICENSE).
