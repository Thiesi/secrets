# Deploying Secrets on Roanoke

Roanoke ops deploys; this is what the app expects. Host: Roanoke (NetBSD, rc.d), behind the station's Apache,
at `https://secrets.networkxxiii.de`.

## Layout

| What | Where |
|---|---|
| Unix user | `secrets` (nologin) |
| Code | `/home/secrets/app`: checkout of a release tag |
| Python | pkgsrc Python 3.13, venv at `/home/secrets/venv` |
| Settings | `/home/secrets/app/.env` (mode 600), see [`env.example`](env.example) |
| Database | `/home/secrets/data/secrets.sqlite` (directory mode 700), created at first start |
| Logs | `/var/log/secrets/` (app log; Apache keeps the access log) |

## Install or update

```sh
su -m secrets -c 'cd /home/secrets/app && git fetch --tags && git checkout vX.Y.Z'
su -m secrets -c '/home/secrets/venv/bin/pip install --require-hashes -r /home/secrets/app/requirements.txt'
su -m secrets -c 'cd /home/secrets/app && /home/secrets/venv/bin/python -m nxsecrets.cli migrate'
/etc/rc.d/secrets restart
```

The app runs from the checkout (`python -m` from `/home/secrets/app`); it isn't installed into the venv.
`requirements.txt` pins every dependency with hashes. All of them are pure Python except `pydantic-core`,
which has no NetBSD wheel. It is built once per version from its hash-pinned source archive, with Rust and
`py313-maturin` from pkgsrc, and installed before the rest:

```sh
grep -A200 '^pydantic-core==' requirements.txt | sed '/# via/q' > /tmp/pc.txt     # the pin with its hashes
python3.13 -m venv --system-site-packages /tmp/pc-build                           # throwaway: sees pkgsrc's maturin
/tmp/pc-build/bin/pip wheel --no-deps --no-build-isolation --no-binary pydantic-core --require-hashes \
    -r /tmp/pc.txt -w /home/secrets/wheels && rm -rf /tmp/pc-build
su -m secrets -c '/home/secrets/venv/bin/pip install --no-deps /home/secrets/wheels/pydantic_core-<version>-*.whl'
su -m secrets -c '/home/secrets/venv/bin/pip install --require-hashes -r /home/secrets/app/requirements.txt'
```

The locally built wheel has its own hash, so it is installed with `--no-deps` first; the hashed install then
finds `pydantic-core` already present at the pinned version. The venv never uses system site packages.

## Run

- uvicorn on `127.0.0.1:<port>` with `--proxy-headers --forwarded-allow-ips 127.0.0.1 --no-access-log`:
  sample rc.d script in [`netbsd/secrets.rc`](netbsd/secrets.rc). The app reads `.env` from its working directory.
- Apache: reverse proxy to that port; drop client-sent `X-Forwarded-For` and add the real one; set
  `X-Forwarded-Proto https`. Request body limit 2 MB on `POST /api/secrets` (50 personal links, each encrypted
  separately), 64 KB elsewhere. `noindex`. The app sets its own security headers including the CSP.
- Health check for the programme lamp: `GET /healthz` answers `ok` when the app and its database respond.

## Periodic work (cron, user `secrets`)

```
*/10 * * * * cd /home/secrets/app && /home/secrets/venv/bin/python -m nxsecrets.cli jobs >> /var/log/secrets/jobs.log 2>&1
```

Ends expired links (deletes their ciphertext), sends "expired unopened" notices, deletes link records 90 days
after they ended, and cleans up stale sessions and unfinished sign-ins.

## Backups

Never back up the live database files. Before the nightly run, as user `secrets`:

```sh
cd /home/secrets/app && /home/secrets/venv/bin/python -m nxsecrets.cli backup /home/secrets/backup/secrets.sqlite
```

This writes a consistent copy with every encrypted secret removed (accounts and link records only), so a
secret deleted after viewing can never come back from a backup. Back up only that file.

## Sign-in

Hydra client `secrets` (confidential, `client_secret_basic`, PKCE S256), scopes `openid email profile`,
redirect `https://secrets.networkxxiii.de/auth/callback`, post-logout redirect `https://secrets.networkxxiii.de/`,
metadata `nx_service=secrets`. Access: `nx-account grant <address> secrets`; admins additionally get
`secrets-admin`. Changes to grants take effect at the user's next sign-in (sessions last at most 7 days,
8 hours idle). To block someone at once: `python -m nxsecrets.cli disable <address|sub>`.

Account deleted at the login service: `python -m nxsecrets.cli forget <sub>` deletes everything Secrets holds
about that account (idempotent).

## Mail

`/usr/sbin/sendmail -t -i -f secrets-noreply@networkxxiii.de`, one recipient per mail, plain text.
Check with `python -m nxsecrets.cli test-mail <address>` (look for `spf=pass` and `dkim=pass`).
`SECRETS_MAIL_ENABLED=false` holds back only the mails with one-time links to recipients.
