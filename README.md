# BIH Secrets — secrets.bihealth.org

Generate passwords, passphrases and keys, and share them through **zero-knowledge one-time links**.
A service of IDEA (formerly BIH IT).

**How the links work:** the browser encrypts the secret (AES-256-GCM, WebCrypto). The key travels only in the
link fragment (`/s/<id>#<key>`), which browsers never send to a server. The server stores ciphertext until the
last allowed view, expiry or revocation, and can't decrypt it.

**Stack:** Python ≥ 3.10, FastAPI, Jinja2, SQLite, plain CSS and vanilla JS modules (no build step, no third-party resources).

## Development

```sh
python -m venv .venv && .venv/bin/pip install -e ".[dev]"     # Windows: .venv\Scripts\...
cp .env.dev .env                                               # dev mode: no gateway check, mails go to the log
uvicorn bihsecrets.app:app --reload
pytest                                                         # API, security, link protocol
python tests/js_interop.py                                     # browser crypto.js vs Python mirror (needs Edge/Chrome)
python tests/e2e_browser.py                                    # full flow in a headless browser (dev server running)
python tests/mobile_shots.py OUTDIR                            # layout checks (desktop + phone) and phone screenshots (dev server running)
python tools/i18n_check.py                                     # German translations complete?
```

## Layout

| Path | What |
|---|---|
| `bihsecrets/api.py` | JSON API for one-time links (`/api/anon/…` is restricted to Charité/BIH networks by b-gw) |
| `bihsecrets/static/js/crypto.js` | Link protocol v1 (browser side) |
| `bihsecrets/web.py` | Gateway check, security headers, CSRF, client IP |
| `bihsecrets/db.py` | SQLite schema and migrations |

Passphrases use the [EFF large word list](https://www.eff.org/dice) (CC BY 3.0 US).
