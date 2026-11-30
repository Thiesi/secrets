"""
Tests run against production-like settings: gateway check on (behind a local
proxy, as on web01), secure cookies over https://testserver, mail captured.
"""
import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="bihsecrets-test-")
os.environ.update({
    "SECRETS_DB_PATH": os.path.join(_tmp, "test.db"),
    "SECRETS_BASE_URL": "https://testserver",
    "SECRETS_DEV_MODE": "false",
    "SECRETS_COOKIE_SECURE": "true",
    "SECRETS_BEHIND_LOCAL_PROXY": "true",
    "SECRETS_TRUSTED_PROXIES": "193.175.174.20",
    "SECRETS_MAIL_ENABLED": "true",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from bihsecrets import mailer, throttle  # noqa: E402
from bihsecrets.app import app  # noqa: E402
from bihsecrets.db import connect, migrate  # noqa: E402

GATEWAY = "193.175.174.20"
VISITOR = "10.32.1.2"


class Client(TestClient):
    """A browser behind b-gw: the request reaches the app from web01's Apache over the local socket."""

    def __init__(self, visitor: str = VISITOR):
        super().__init__(app, base_url="https://testserver", client=("127.0.0.1", 50000))
        self.visitor = visitor
        # As web01's Apache forwards it: mod_remoteip has turned b-gw's entry into REMOTE_ADDR, and the
        # vhost sets X-Secrets-Peer (TCP peer = b-gw) and X-Secrets-Client (REMOTE_ADDR = visitor).
        self.headers.update({"X-Forwarded-For": visitor, "X-Secrets-Peer": GATEWAY, "X-Secrets-Client": visitor,
                             "Origin": "https://testserver"})

    def csrf(self) -> str:
        if "__Host-secrets_csrf" not in self.cookies:
            self.get("/healthz")
            self.get("/")
        return self.cookies["__Host-secrets_csrf"]

    def api(self, path: str, body: dict):
        return self.post(path, json=body, headers={"X-CSRF-Token": self.csrf()})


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


def query(sql: str, *args):
    conn = connect()
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()
