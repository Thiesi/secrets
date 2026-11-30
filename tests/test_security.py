"""Gateway check, client IP, CSRF/Origin, headers."""
from fastapi.testclient import TestClient

from bihsecrets.app import app
from client_crypto import create_link
from conftest import GATEWAY, Client


def raw_client(peer="127.0.0.1", **headers):
    c = TestClient(app, base_url="https://testserver", client=(peer, 50000))
    c.headers.update({k.replace("_", "-"): v for k, v in headers.items()})
    return c


def test_requests_not_via_gateway_are_refused():
    # Straight to the socket, no headers from web01's Apache: only /healthz answers.
    with raw_client() as c:
        assert c.get("/").status_code == 403
        assert c.get("/healthz").status_code == 200
    # Someone reaching web01:443 directly: Apache sets X-Secrets-Peer to *their* address.
    with raw_client(X_Secrets_Peer="5.6.7.8", X_Forwarded_For=f"1.2.3.4, {GATEWAY}") as c:
        assert c.get("/").status_code == 403
    # X-Forwarded-For alone proves nothing (with mod_remoteip on web01 it no longer contains b-gw anyway).
    with raw_client(X_Forwarded_For=f"1.2.3.4, {GATEWAY}") as c:
        assert c.get("/").status_code == 403
    # A non-local peer can't vouch for itself with the header.
    with raw_client(peer="10.0.0.9", X_Secrets_Peer=GATEWAY) as c:
        assert c.get("/").status_code == 403
    with raw_client(X_Secrets_Peer=GATEWAY, X_Secrets_Client="10.32.1.2") as c:
        assert c.get("/").status_code == 200


def test_client_ip_comes_from_web01s_header():
    from starlette.requests import Request

    from bihsecrets.web import client_ip

    def req(**h):
        headers = [(k.replace("_", "-").lower().encode(), v.encode()) for k, v in h.items()]
        return Request({"type": "http", "headers": headers, "client": ("127.0.0.1", 1)})

    # A forged X-Forwarded-For from the client stays in the header but is ignored.
    assert client_ip(req(x_secrets_peer=GATEWAY, x_secrets_client="10.32.1.2", x_forwarded_for="6.6.6.6, 10.32.1.2")) == "10.32.1.2"
    # Without the client header, the last XFF entry (appended by web01's mod_proxy) is used.
    assert client_ip(req(x_secrets_peer=GATEWAY, x_forwarded_for="6.6.6.6, 10.32.1.2")) == "10.32.1.2"
    # Via b-gw but without any forwarding entry (Ops: Apache test case E): not b-gw's own address.
    assert client_ip(req(x_secrets_peer=GATEWAY, x_secrets_client=GATEWAY)) == "unknown"
    # Not via the gateway: no header is trusted.
    assert client_ip(req(x_secrets_client="1.1.1.1")) == "127.0.0.1"


def test_security_headers(client):
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
    assert r.headers["referrer-policy"] == "same-origin"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY"
    css = client.get("/static/css/app.css")
    assert css.headers["cache-control"] == "no-cache" and "etag" in css.headers
    import re
    assert re.search(r'app\.css\?v=[0-9a-f]{10}"', r.text)


def test_csrf_and_origin_required(client):
    link = create_link({"v": 1, "s": "x"})
    body = {"link": link["body"], "hours": 1}
    assert client.post("/api/anon/secrets", json=body).status_code == 403                       # no token
    assert client.post("/api/anon/secrets", json=body, headers={"X-CSRF-Token": "x" * 43}).status_code == 403
    token = client.csrf()
    assert client.post("/api/anon/secrets", json=body,
                       headers={"X-CSRF-Token": token, "Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/anon/secrets", json=body, headers={"X-CSRF-Token": token}).status_code == 200


def test_origin_null_form_posts_are_accepted(client, outbox):
    """Regression (go-live, 24 Nov): browsers sent "Origin: null" on the registration form."""
    data = {"email": "a.mueller@bih-charite.de", "name": "Anna", "password": "lange-sichere-passphrase-42", "csrf": client.csrf()}
    r = client.post("/register", data=data, headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"}, follow_redirects=False)
    assert r.status_code == 303
    # Without Origin and Sec-Fetch-Site (older browsers), the CSRF token decides.
    r = client.post("/forgot", data={"email": "x@charite.de", "csrf": client.csrf()}, headers={"Origin": "null"}, follow_redirects=False)
    assert r.status_code == 303
    assert client.post("/forgot", data={"email": "x@charite.de", "csrf": "wrong"}, headers={"Origin": "null"}).status_code == 403


def test_cross_site_requests_are_refused(client):
    token = client.csrf()
    for headers in ({"Sec-Fetch-Site": "cross-site", "Origin": "null"}, {"Sec-Fetch-Site": "same-site"},
                    {"Origin": "https://evil.example"}):
        r = client.post("/forgot", data={"email": "x@charite.de", "csrf": token}, headers=headers)
        assert r.status_code == 403, headers


def test_templates_have_no_inline_styles_or_scripts():
    """The CSP forbids them; a stray one would silently break in the browser."""
    import pathlib
    import re

    for path in pathlib.Path("bihsecrets/templates").glob("*.html"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"\sstyle=", text), path
        assert not re.search(r"\son[a-z]+=", text), path
        for m in re.finditer(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", text, re.S):
            assert "src=" in m["attrs"] or 'type="application/json"' in m["attrs"], path


def test_reveal_page_renders_for_any_visitor():
    with Client(visitor="80.1.2.3") as c:
        assert c.get("/s/AAAAAAAAAAAAAAAAAAAAAA").status_code == 200
