"""Mail addresses at the station's domain are shown as …@NETWORKXXIII.de (Thiesi, 2026-12-18). Display only: stored and
compared values stay lowercase, other domains stay as stored, and inputs accept either spelling."""
from nxsecrets import notify
from nxsecrets.util import show_address
from client_crypto import create_link, probe
from conftest import query, sign_in
from test_signin import form

STORED, SHOWN = "kim@networkxxiii.de", "kim@NETWORKXXIII.de"


def test_only_the_stations_own_domain_changes():
    assert show_address(STORED) == show_address("kim@NetWorkXXIII.de") == SHOWN
    for other in ("a@example.org", "a@mail.networkxxiii.de", "a@networkxxiii.de.example.org", "a@notnetworkxxiii.de"):
        assert show_address(other) == other
    assert show_address(None) == ""


def test_pages_and_mails_show_capitals_and_store_lowercase(client, provider, outbox):
    sign_in(client, provider, email="Kim@NETWORKXXIII.de", name="Kim", services=("secrets", "secrets-admin"))
    assert query("SELECT email FROM users")[0]["email"] == STORED
    links = [create_link({"v": 1, "s": "pw"}) for _ in range(2)]
    r = client.api("/api/secrets", {
        "links": [dict(lk["body"], recipient=to, k1=lk["k1"]) for lk, to in zip(links, ("Robin@NETWORKXXIII.de", "x@example.net"), strict=True)],
        "hours": 24, "max_views": 1, "mode": "personal", "label": "lab-mikroskop", "kind": "password"})
    assert r.status_code == 200, r.text
    assert [r["recipient"] for r in query("SELECT recipient FROM links ORDER BY rowid")] == ["robin@networkxxiii.de", "x@example.net"]

    mail = outbox[0]
    assert mail["To"] == "robin@networkxxiii.de"                       # delivery
    assert mail["Reply-To"] == SHOWN and f"Kim ({SHOWN})" in mail.get_content()
    sid = query("SELECT id FROM shares")[0]["id"]
    row = {"sender_lang": "en", "sender_email": STORED, "label": "x", "recipient": "robin@networkxxiii.de", "max_views": 1, "share_id": sid}
    notify.opened(row, 1, "Firefox")
    assert outbox[-1]["To"] == STORED and "(robin@NETWORKXXIII.de)" in outbox[-1].get_content()
    notify.expired_unopened({"email": STORED, "lang": "en"}, {"label": "x", "id": sid}, ["robin@networkxxiii.de"])
    assert "robin@NETWORKXXIII.de" in outbox[-1].get_content()

    for path, expected in (("/account", SHOWN), ("/admin", SHOWN), ("/admin?q=KIM@NetWorkXXIII.de", SHOWN),
                           (f"/links/{sid}", "Sent by e-mail to robin@NETWORKXXIII.de"), ("/links?q=ROBIN@NETWORKXXIII.de", "lab-mikroskop")):
        text = client.get(path).text
        assert expected in text and "@networkxxiii.de" not in text, path
    assert "x@example.net" in client.get(f"/links/{sid}").text

    uid = query("SELECT id FROM users")[0]["id"]
    assert form(client, f"/admin/users/{uid}", {"action": "enable"}).headers["location"].endswith("q=kim%40NETWORKXXIII.de")


def test_link_page_script_gets_the_stored_address(client, provider):
    """The page script formats the sender (common.js showAddress); the API keeps the stored value."""
    sign_in(client, provider, email=STORED, name="Kim")
    lk = create_link({"v": 1, "s": "x"})
    client.api("/api/secrets", {"links": [lk["body"]], "hours": 1, "max_views": 1})
    assert client.api(f"/api/s/{lk['id']}/info", {"probe": probe(lk["k1"])}).json()["sender"]["email"] == STORED
    assert "showAddress(info.sender.email)" in client.get("/static/js/reveal-page.js").text
