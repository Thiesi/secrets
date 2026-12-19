# Secrets: a NETWORK XXIII service

Generate passwords, passphrases and keys, and share them through **zero-knowledge one-time links**.
Runs at `https://Secrets.NETWORKXXIII.de`, part of [NETWORK XXIII](https://NETWORKXXIII.de).

**How the links work:** the browser encrypts the secret (AES-256-GCM, WebCrypto). The key travels only in the
link fragment (`/s/<id>#<key>`), which browsers never send to a server. The server stores ciphertext until the
last allowed view, expiry or revocation, and can't decrypt it. When the app mails a link for you, the browser
hands it the link once for that mail; it isn't stored. Add a passphrase for links the server could never open.

**Incoming:** recipients who use Secrets themselves can open mailed secrets at `/incoming` without the mail. Each
browser they sign in with holds its own key pair (private half not extractable); the sender's browser encrypts
the link key for each of them, so the server still can't read anything.

**Who can do what:** generating and copying works for everyone. Creating links needs a NETWORK XXIII account
with the `secrets` grant, signed in through the station's login service (`login.NETWORKXXIII.de`, OpenID
Connect). There are no local accounts or passwords; admins have the `secrets-admin` grant.

**Stack:** Python ≥ 3.10, FastAPI, Jinja2, SQLite, plain CSS and vanilla JS modules (no build step, no
third-party resources). Look and type follow the station's design rules (Raza skin, Chakra Petch, Share Tech
Mono, Outfit), served from the app itself.

## Development

```sh
python -m venv .venv && .venv/bin/pip install -e ".[dev]"     # Windows: .venv\Scripts\...
cp .env.dev .env                                               # dev mode: local sign-in form, mails go to dev-mail.log
uvicorn nxsecrets.app:app --reload
pytest                                                         # API, sign-in (fake login service), security, CLI
python tests/js_interop.py                                     # browser crypto.js vs Python mirror (needs Edge/Chrome)
python tests/e2e_browser.py                                    # full flow in a headless browser (dev server running)
python tests/mobile_shots.py OUTDIR                            # layout checks (desktop + phone) and phone screenshots (dev server running)
python tools/i18n_check.py                                     # German translations complete?
```

In dev mode without `SECRETS_OIDC_CLIENT_SECRET`, `/login` shows a local form that signs you in as anyone
(optionally with the admin grant). It doesn't exist outside dev mode.

## Layout

| Path | What |
|---|---|
| `nxsecrets/oidc.py`, `accounts.py` | Sign-in through the login service (code flow + PKCE, service grant), sessions, account page |
| `nxsecrets/api.py` | JSON API for one-time links |
| `nxsecrets/incoming.py`, `static/js/device.js`, `incoming-page.js` | Incoming page, recipients' browsers and their keys |
| `nxsecrets/static/js/crypto.js` | Link protocol v1 (browser side) |
| `nxsecrets/web.py` | Security headers, CSRF, client IP |
| `nxsecrets/db.py` | SQLite schema and migrations |
| `nxsecrets/cli.py` | Operator commands: jobs, backup (without ciphertext), forget, disable |
| `deploy/` | Roanoke: settings, rc.d sample, cron, backups, sign-in client |

Fonts: Chakra Petch, Outfit and Share Tech Mono under the SIL Open Font License 1.1 (`nxsecrets/static/fonts/`).
Passphrases use the [EFF large word list](https://www.eff.org/dice) (CC BY 3.0 US).
