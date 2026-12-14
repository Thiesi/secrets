"""No dead ends (station rule): every page offers a next step, and the header shows who is signed in the way the
station header does (figure and short name, never the address)."""
from nxsecrets import api, pages


def test_signed_in_chip_shows_the_name_not_the_address(anna):
    r = anna.get("/")
    assert 'class="btn-top who" href="/account"' in r.text
    assert '<span class="who-icon" aria-hidden="true"></span><span class="who-name">Anna Müller</span>' in r.text
    assert 'aria-label="Signed in as Anna Müller. Your account"' in r.text
    assert "anna@example.org" not in r.text
    anna.get("/lang/de?next=/")
    assert 'title="Angemeldet als Anna Müller · Konto"' in anna.get("/").text
    assert "anna@example.org" in anna.get("/account").text   # the full address lives on the account page only


def test_unexpected_error_gets_the_apps_own_page(anna, monkeypatch):
    def broken():
        raise RuntimeError("boom")

    monkeypatch.setattr(pages, "generator_groups", broken)
    r = anna.get("/")
    assert r.status_code == 500
    assert "That didn&#39;t work" in r.text and "Something went wrong on our side" in r.text
    assert 'href="/">Back to the start page' in r.text
    assert 'class="who-name">Anna Müller<' in r.text                 # still signed in, not "Sign in"
    assert r.headers["Content-Security-Policy"].startswith("default-src 'none'")
    assert r.headers["Cache-Control"] == "no-store"


def test_unexpected_api_error_answers_in_json(client, monkeypatch):
    def broken(*a, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(api, "_load_link", broken)
    r = client.api("/api/s/AAAAAAAAAAAAAAAAAAAAAA/info", {"probe": "A" * 43})
    assert r.status_code == 500 and r.json()["error"] == "server"


def test_error_and_404_pages_know_who_is_signed_in(anna):
    assert 'class="who-name">Anna Müller<' in anna.get("/no/such/page").text
    r = anna.post("/logout", data={"csrf": "wrong"})
    assert r.status_code == 403 and 'class="who-name">Anna Müller<' in r.text


def test_reveal_page_has_a_way_on_in_every_state(client):
    r = client.get("/s/AAAAAAAAAAAAAAAAAAAAAA")
    text = r.text
    assert text.count('<a href="/how">What is this?</a>') == 2                 # loading/no-JS and before the reveal
    assert '<a class="btn secondary" href="https://NetWorkXXIII.de/">Done</a>' in text
    assert 'id="btn-change" href="https://login.NetWorkXXIII.de/account" hidden>Sign in to change it' in text
    assert 'id="btn-reload" hidden>Reload' in text and 'href="/how">What is Secrets?' in text
    assert 'href="mailto:webmaster@networkxxiii.de">Tell us' in text
