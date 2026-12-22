# Contributing / Contribuir

Issues and pull requests are welcome in English or Spanish.
Aceptamos issues y pull requests en español o en inglés.

```bash
git clone https://github.com/gurexdev/phishvigia && cd phishvigia
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check .
```

- Tests never use the network. `python tests/live_check.py` tries the real services by hand.
- Text for people goes in `src/phishvigia/i18n.py`, in both languages.
- Do not paste real victims' data or active phishing links. Write `evil[.]com`.
- A useful first contribution: impersonation words or endings common in your country
  (`KEYWORDS` and `SUFFIXES` in `variants.py`), with an example of where you saw them.
