"""Silent sign-in check: someone signed in at the login service (hint cookie nx_sso_hint) is signed in here without
a prompt, once per browser session, never on secret links, and quietly left anonymous whenever that doesn't work."""
import logging
import urllib.parse

import pytest

from nxsecrets import cli, oidc
from conftest import Client, query, sign_in

TRIED = "__Host-secrets_sso_tried"


def with_hint(client):
    client.cookies.set("nx_sso_hint", "1")
    return client


def silent_round_trip(client, provider, path="/how?x=1"):
    """Visit a page with the hint; returns (first response, callback response)."""
    r = client.get(path, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://login.test/oauth2/auth?"), r.status_code
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))
    assert q["prompt"] == "none" and q["code_challenge_method"] == "S256"
    assert TRIED in client.cookies           # set on the redirect itself: nothing can loop
    back = provider.authorize(r.headers["location"])
    return r, client.get("/auth/callback", params=back, follow_redirects=False)


def test_no_hint_no_redirect(client, provider):
    for path in ("/", "/how", "/no/such/page"):
        assert client.get(path, follow_redirects=False).status_code in (200, 404)
    assert provider.prompts == [] and TRIED not in client.cookies


def test_signed_in_at_the_station_signs_in_here(client, provider):
    with_hint(client)
    provider.next_claims = {"sub": "s-1", "email": "anna@example.org", "name": "Anna", "nx_services": ["secrets"]}
    _, r = silent_round_trip(client, provider)
    assert r.status_code == 303 and r.headers["location"] == "/how?x=1"
    assert client.get("/account").status_code == 200
    assert client.get("/", follow_redirects=False).status_code == 200      # signed in: no further check


@pytest.mark.parametrize("error", ["login_required", "interaction_required", "access_denied"])
def test_not_now_answers_leave_the_visitor_anonymous_without_a_message(client, provider, caplog, error):
    with_hint(client)
    provider.silent_error = error
    with caplog.at_level(logging.WARNING, logger="nxsecrets.accounts"):
        _, r = silent_round_trip(client, provider)
    assert r.status_code == 303 and r.headers["location"] == "/how?x=1"   # no ?done=…, no error page
    assert not caplog.records
    page = client.get("/how?x=1", follow_redirects=False)
    assert page.status_code == 200 and provider.prompts == ["none"]        # once per browser session
    assert not query("SELECT 1 FROM users")


def consent_retry(client, provider, path="/how?x=1"):
    """prompt=none answered with consent_required: returns the callback response for the retry."""
    provider.silent_error = "consent_required"
    _, r = silent_round_trip(client, provider, path)
    assert r.status_code == 303 and r.headers["location"].startswith("https://login.test/oauth2/auth?")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))
    assert "prompt" not in q and q["code_challenge_method"] == "S256"
    back = provider.authorize(r.headers["location"])
    return client.get("/auth/callback", params=back, follow_redirects=False)


def test_consent_required_retries_once_without_prompt_none(client, provider):
    """Hydra wants remembered consent for prompt=none; the login itself has passed, so the retry needs no page."""
    with_hint(client)
    provider.next_claims = {"sub": "s-1", "email": "anna@example.org", "name": "Anna", "nx_services": ["secrets"]}
    r = consent_retry(client, provider)
    assert r.status_code == 303 and r.headers["location"] == "/how?x=1"
    assert provider.prompts == ["none", None]
    assert client.get("/account").status_code == 200
    assert len(provider.token_requests) == 1     # one code redeemed: the retry's


@pytest.mark.parametrize("error", ["login_required", "consent_required", "access_denied", "server_error"])
def test_a_retry_that_fails_is_quiet_and_not_repeated(client, provider, error):
    with_hint(client)
    provider.error = error
    r = consent_retry(client, provider)
    assert r.status_code == 303 and r.headers["location"] == "/how?x=1"   # no error page, no third request
    assert provider.prompts == ["none", None]
    assert client.get("/how?x=1", follow_redirects=False).status_code == 200
    assert not query("SELECT 1 FROM users")


def test_a_retry_without_the_grant_is_quiet(client, provider):
    with_hint(client)
    provider.next_claims = {"sub": "s-2", "email": "bob@example.org", "nx_services": ["mail"]}
    r = consent_retry(client, provider, "/")
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert not query("SELECT 1 FROM users")


def test_other_errors_are_quiet_too_but_logged(client, provider, caplog):
    with_hint(client)
    provider.silent_error = "server_error"
    with caplog.at_level(logging.WARNING, logger="nxsecrets.accounts"):
        _, r = silent_round_trip(client, provider)
    assert r.headers["location"] == "/how?x=1"
    assert "server_error" in caplog.text


def test_without_the_grant_quietly_anonymous(client, provider):
    """Signed in at the station, but no Secrets grant: they never asked to sign in here, so no 'No access' page."""
    with_hint(client)
    provider.next_claims = {"sub": "s-2", "email": "bob@example.org", "nx_services": ["mail"]}
    _, r = silent_round_trip(client, provider, "/")
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert not query("SELECT 1 FROM users")
    # An explicit sign-in still says why.
    assert sign_in(client, provider, email="bob@example.org", services=["mail"]).status_code == 403


def test_disabled_account_quietly_anonymous(client, provider):
    sign_in(client, provider, sub="s-3")
    assert cli.main(["disable", "s-3"]) == 0
    with Client() as c:
        with_hint(c)
        provider.next_claims = {"sub": "s-3", "email": "anna@example.org", "nx_services": ["secrets"]}
        _, r = silent_round_trip(c, provider, "/")
        assert r.status_code == 303 and r.headers["location"] == "/"
        assert c.get("/account", follow_redirects=False).status_code == 303   # not signed in


@pytest.mark.parametrize("path", [
    "/s/AAAAAAAAAAAAAAAAAAAAAA", "/static/css/app.css", "/healthz", "/login", "/auth/callback", "/lang/de",
])
def test_never_on_secret_links_assets_or_sign_in_paths(client, provider, path):
    with_hint(client)
    r = client.get(path, follow_redirects=False)
    assert "prompt=none" not in r.headers.get("location", ""), path    # /login itself is an explicit sign-in
    assert TRIED not in client.cookies


def test_never_on_the_api(client, provider):
    token = client.csrf()
    with_hint(client)
    r = client.post("/api/s/AAAAAAAAAAAAAAAAAAAAAA/info", json={"probe": "A" * 43}, headers={"X-CSRF-Token": token})
    assert r.status_code == 404 and r.json()["error"] == "not_found"
    assert provider.prompts == []


@pytest.mark.parametrize("headers", [{"Sec-Fetch-Dest": "iframe"}, {"Sec-Fetch-Mode": "cors"}, {"Sec-Purpose": "prefetch"}])
def test_only_for_page_navigations(client, provider, headers):
    with_hint(client)
    assert client.get("/", headers=headers, follow_redirects=False).status_code == 200


def test_navigation_headers_from_a_real_browser_are_fine(client, provider):
    with_hint(client)
    provider.silent_error = "login_required"
    r = client.get("/", headers={"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}, follow_redirects=False)
    assert r.status_code == 303 and "prompt=none" in r.headers["location"]


def test_no_silent_sign_in_after_signing_out(anna, provider):
    with_hint(anna)
    anna.post("/logout", data={"csrf": anna.csrf()}, follow_redirects=False)
    assert TRIED in anna.cookies
    assert anna.get("/", follow_redirects=False).status_code == 200
    assert provider.prompts == [None]       # only the explicit sign-in of the fixture


def test_no_silent_sign_in_after_deleting_my_data(anna, provider):
    with_hint(anna)
    anna.post("/account/delete", data={"confirm": "yes", "csrf": anna.csrf()}, follow_redirects=False)
    assert anna.get("/", follow_redirects=False).status_code == 200
    assert not query("SELECT 1 FROM users")


def test_login_service_unreachable_page_still_served_and_not_retried(client, monkeypatch):
    def down(*a, **kw):
        raise oidc.SignInError("connection refused")
    monkeypatch.setattr(oidc, "_get_json", down)
    with_hint(client)
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 200 and TRIED in client.cookies


def test_silent_checks_do_not_use_up_the_sign_in_limit(provider):
    from nxsecrets.config import settings
    for _ in range(settings.limit_login_per_10min + 2):
        with Client() as c:
            with_hint(c)
            provider.silent_error = "login_required"
            silent_round_trip(c, provider, "/")
    with Client() as c:
        assert c.get("/login", follow_redirects=False).status_code == 303
