"""
Tests run against production-like settings: secure cookies over https://testserver, mail captured, and a fake
login service standing in for login.NETWORKXXIII.de (discovery, authorization, token endpoint), so the real
sign-in code runs end to end: state, nonce, PKCE, Basic auth, claim checks.
"""
import base64
import hashlib
import json
import os
import tempfile
import time
import urllib.parse

_tmp = tempfile.mkdtemp(prefix="nxsecrets-test-")
os.environ.update({
    "SECRETS_DB_PATH": os.path.join(_tmp, "test.db"),
    "SECRETS_BASE_URL": "https://testserver",
    "SECRETS_STATION_URL": "https://NETWORKXXIII.de",   # not whatever a local .env says
    "SECRETS_DEV_MODE": "false",
    "SECRETS_COOKIE_SECURE": "true",
    "SECRETS_MAIL_ENABLED": "true",
    "SECRETS_MAIL_TRANSPORT": "smtp",
    "SECRETS_OIDC_ISSUER": "https://login.test",
    "SECRETS_OIDC_CLIENT_ID": "secrets",
    "SECRETS_OIDC_CLIENT_SECRET": "test-secret",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from nxsecrets import mailer, oidc, throttle  # noqa: E402
from nxsecrets.app import app  # noqa: E402
from nxsecrets.db import connect, migrate  # noqa: E402

VISITOR = "203.0.113.7"
ISSUER = "https://login.test/"


class FakeProvider:
    """Hydra as far as the app sees it. Each authorization request gets a code bound to its PKCE challenge."""

    def __init__(self):
        self.codes: dict[str, dict] = {}
        self.next_claims: dict = {}
        self.token_requests: list[dict] = []
        self.overrides: dict = {}
        self.prompts: list = []          # the prompt parameter of each authorization request
        self.silent_error: str | None = None   # how to answer prompt=none (None: sign in without asking)
        self.error: str | None = None          # how to answer requests without prompt=none (None: sign in)

    def discovery(self) -> dict:
        return {"issuer": ISSUER, "authorization_endpoint": "https://login.test/oauth2/auth",
                "token_endpoint": "https://login.test/oauth2/token", "end_session_endpoint": "https://login.test/oauth2/sessions/logout"}

    def authorize(self, url: str) -> dict:
        """Called with the URL the app redirected to; returns the callback query (state, code)."""
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        assert q["response_type"] == "code" and q["client_id"] == "secrets" and q["code_challenge_method"] == "S256"
        assert q["redirect_uri"] == "https://testserver/auth/callback" and set(q["scope"].split()) == {"openid", "email", "profile"}
        self.prompts.append(q.get("prompt"))
        if q.get("prompt") == "none" and self.silent_error:
            return {"state": q["state"], "error": self.silent_error}
        if q.get("prompt") != "none" and self.error:
            return {"state": q["state"], "error": self.error}
        code = base64.urlsafe_b64encode(os.urandom(12)).decode()
        claims = {"iss": ISSUER, "aud": ["secrets"], "exp": int(time.time()) + 300, "iat": int(time.time()),
                  "nonce": q["nonce"], "email_verified": True, **self.next_claims, **self.overrides}
        self.codes[code] = {"challenge": q["code_challenge"], "claims": claims}
        return {"state": q["state"], "code": code}

    def get_json(self, url: str, data: bytes | None = None, headers: dict | None = None) -> dict:
        if url.endswith("/.well-known/openid-configuration"):
            assert url == "https://login.test/.well-known/openid-configuration"
            return self.discovery()
        assert url == "https://login.test/oauth2/token" and data is not None
        form = dict(urllib.parse.parse_qsl(data.decode()))
        self.token_requests.append(form)
        assert headers["Authorization"] == "Basic " + base64.b64encode(b"secrets:test-secret").decode()
        entry = self.codes.pop(form["code"], None)
        if entry is None:
            raise oidc.SignInError("invalid_grant")
        verifier_hash = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if verifier_hash != entry["challenge"]:
            raise oidc.SignInError("PKCE mismatch")
        return {"access_token": "at", "token_type": "bearer", "id_token": make_jwt(entry["claims"])}


def make_jwt(claims: dict) -> str:
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{part({'alg': 'RS256', 'kid': 'test'})}.{part(claims)}.c2lnbmF0dXJl"


@pytest.fixture(autouse=True)
def provider(monkeypatch):
    p = FakeProvider()
    monkeypatch.setattr(oidc, "_get_json", p.get_json)
    monkeypatch.setattr(oidc, "_discovery", None)
    return p


class Client(TestClient):
    """A browser. Behind Roanoke's Apache, uvicorn's --proxy-headers turns the forwarded address into the client."""

    def __init__(self, visitor: str = VISITOR):
        super().__init__(app, base_url="https://testserver", client=(visitor, 50000))
        self.headers.update({"Origin": "https://testserver"})

    def csrf(self) -> str:
        if "__Host-secrets_csrf" not in self.cookies:
            self.get("/healthz")
            self.get("/")
        return self.cookies["__Host-secrets_csrf"]

    def api(self, path: str, body: dict):
        return self.post(path, json=body, headers={"X-CSRF-Token": self.csrf()})


def sign_in(client, provider, email="anna@example.org", name="Anna Müller", services=("mail", "secrets"), sub=None):
    """The full round trip through the fake login service. Returns the callback response."""
    provider.next_claims = {"sub": sub or f"sub-{email}", "email": email, "name": name, "nx_services": list(services)}
    r = client.get("/login", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://login.test/oauth2/auth?"), r.text
    back = provider.authorize(r.headers["location"])
    return client.get("/auth/callback", params=back, follow_redirects=False)


@pytest.fixture(autouse=True)
def fresh_db():
    path = os.environ["SECRETS_DB_PATH"]
    for suffix in ("", "-wal", "-shm"):
        try:
            os.remove(path + suffix)
        except FileNotFoundError:
            pass
    migrate()
    throttle.reset()
    yield


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setattr(mailer, "deliver", lambda msgs: (sent.extend(msgs), (len(msgs), 0))[1])
    return sent


@pytest.fixture
def client():
    with Client() as c:
        yield c


@pytest.fixture
def anna(client, provider):
    """A signed-in user with the service grant."""
    r = sign_in(client, provider)
    assert r.status_code == 303, r.text
    return client


def query(sql: str, *args):
    conn = connect()
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()
