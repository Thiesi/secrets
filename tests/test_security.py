"""Client IP, CSRF/Origin, headers, templates under the CSP."""
from client_crypto import create_link
from conftest import Client


def test_client_ip_is_the_address_uvicorn_resolved():
    """uvicorn --proxy-headers --forwarded-allow-ips 127.0.0.1 sets the client from Apache's X-Forwarded-For.
    The app itself never reads forwarding headers, so a client can't pick its own rate-limit bucket."""
    from starlette.requests import Request

    from nxsecrets.web import client_ip

    def req(client, **h):
        headers = [(k.replace("_", "-").lower().encode(), v.encode()) for k, v in h.items()]
        return Request({"type": "http", "headers": headers, "client": client})

    assert client_ip(req(("203.0.113.7", 1), x_forwarded_for="6.6.6.6")) == "203.0.113.7"
    assert client_ip(req(None)) == "?"


def test_security_headers(client):
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
    assert "font-src 'self'" in csp and "https:" not in csp          # fonts and logo come from this host
    assert r.headers["referrer-policy"] == "same-origin"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-robots-tag"] == "noindex, nofollow"
    assert '<meta name="darkreader-lock">' in r.text     # Dark Reader would repaint the station colours
    css = client.get("/static/css/app.css")
    assert css.headers["cache-control"] == "no-cache" and "etag" in css.headers
    import re
    assert re.search(r'app\.css\?v=[0-9a-f]{10}"', r.text)
    assert client.get("/static/fonts/outfit-variable.woff2").status_code == 200
    # Field edges need 3:1 against the page (WCAG 1.4.11); hairlines keep the darker --line.
    assert re.search(r"textarea \{[^}]*border: 1px solid var\(--field-line\)", css.text)
    assert client.get("/static/img/networkxxiii-landscape.svg").status_code == 200


def test_csrf_and_origin_required(anna):
    link = create_link({"v": 1, "s": "x"})
    body = {"links": [link["body"]], "hours": 1, "max_views": 1}
    assert anna.post("/api/secrets", json=body).status_code == 403                       # no token
    assert anna.post("/api/secrets", json=body, headers={"X-CSRF-Token": "x" * 43}).status_code == 403
    token = anna.csrf()
    assert anna.post("/api/secrets", json=body, headers={"X-CSRF-Token": token, "Origin": "https://evil.example"}).status_code == 403
    assert anna.post("/api/secrets", json=body, headers={"X-CSRF-Token": token}).status_code == 200


def test_origin_null_form_posts_are_accepted(anna):
    """Regression (BIH go-live): browsers sent "Origin: null" on same-site form posts."""
    r = anna.post("/account/sessions/end-others", data={"csrf": anna.csrf()},
                  headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"}, follow_redirects=False)
    assert r.status_code == 303
    # Without Origin and Sec-Fetch-Site (older browsers), the CSRF token decides.
    r = anna.post("/account/sessions/end-others", data={"csrf": anna.csrf()}, headers={"Origin": "null"}, follow_redirects=False)
    assert r.status_code == 303
    assert anna.post("/account/sessions/end-others", data={"csrf": "wrong"}, headers={"Origin": "null"}).status_code == 403


def test_cross_site_requests_are_refused(anna):
    token = anna.csrf()
    for headers in ({"Sec-Fetch-Site": "cross-site", "Origin": "null"}, {"Sec-Fetch-Site": "same-site"},
                    {"Origin": "https://evil.example"}):
        r = anna.post("/logout", data={"csrf": token}, headers=headers, follow_redirects=False)
        assert r.status_code == 403, headers
    assert anna.get("/account").status_code == 200    # still signed in


def test_dev_sign_in_is_off_in_production(client):
    r = client.post("/login/dev", data={"email": "x@example.org", "csrf": client.csrf()})
    assert r.status_code == 404


def test_templates_have_no_inline_styles_or_scripts():
    """The CSP forbids them; a stray one would silently break in the browser."""
    import pathlib
    import re

    for path in pathlib.Path("nxsecrets/templates").glob("*.html"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"\sstyle=", text), path
        assert not re.search(r"\son[a-z]+=", text), path
        for m in re.finditer(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", text, re.S):
            assert "src=" in m["attrs"] or 'type="application/json"' in m["attrs"], path


def test_reveal_page_renders_for_any_visitor():
    with Client(visitor="198.51.100.4") as c:
        r = c.get("/s/AAAAAAAAAAAAAAAAAAAAAA")
        assert r.status_code == 200 and 'href="/login' not in r.text     # recipients aren't asked to sign in


def test_unknown_address_gets_the_station_404(client):
    from nxsecrets.pages import CURSES, KOSH
    r = client.get("/no/such/page")
    assert r.status_code == 404
    assert "<title>Not found · Secrets · NETWORK XXIII</title>" in r.text
    assert "Error 404 · Secrets" in r.text and "starbursted without us" in r.text
    assert any(f'class="curse">{c}<' in r.text for c in CURSES)
    assert any(k.replace("'", "&#39;") in r.text for k in KOSH)
    assert 'href="https://NETWORKXXIII.de/"' in r.text
    client.get("/lang/de?next=/")
    r = client.get("/no/such/page")
    assert r.status_code == 404 and "in den Starburst gesprungen" in r.text and '<blockquote class="kosh" lang="en">' in r.text


def test_secret_links_keep_their_own_pages():
    """The 404 page is only for addresses that don't exist: an unknown or used-up secret link still gets the
    reveal page (which asks the API), and the API still answers in JSON."""
    with Client(visitor="198.51.100.4") as c:
        r = c.get("/s/AAAAAAAAAAAAAAAAAAAAAA")
        assert r.status_code == 200 and "Error 404" not in r.text
        r = c.post("/api/s/AAAAAAAAAAAAAAAAAAAAAA/info", json={"probe": "A" * 43}, headers={"X-CSRF-Token": c.csrf()})
        assert r.status_code == 404 and r.json()["error"] == "not_found"
        r = c.get("/api/nothing-here")
        assert r.status_code == 404 and r.headers["content-type"].startswith("application/json")
