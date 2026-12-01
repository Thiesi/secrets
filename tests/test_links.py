"""One-time links: create, info, reveal, burn, passphrase, limits, expiry."""
from nxsecrets.util import iso, utcnow
from client_crypto import auth, create_link, decrypt, probe
from conftest import query


def make_link(client, payload=None, passphrase=None, hours=24, views=1):
    """Creates a link as the signed-in user of this client."""
    link = create_link(payload or {"v": 1, "s": "t7#Kq2vR!mZ9wPc4", "k": "password"}, passphrase)
    r = client.api("/api/secrets", {"links": [link["body"]], "hours": hours, "max_views": views, "kind": "password"})
    assert r.status_code == 200, r.text
    return link


def test_full_cycle_burns_after_one_view(anna):
    link = make_link(anna)
    info = anna.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])})
    assert info.status_code == 200
    assert info.json()["views_left"] == 1 and info.json()["passphrase"] is False
    assert info.json()["sender"] == {"name": "Anna Müller", "email": "anna@example.org"}

    r = anna.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"])})
    assert r.status_code == 200
    data = r.json()
    assert data["last"] is True
    assert decrypt(link["k1"], data["ciphertext"], data["iv"])["s"] == "t7#Kq2vR!mZ9wPc4"

    # The ciphertext is gone from the database.
    row = query("SELECT state, ciphertext, iv FROM links WHERE id = ?", link["id"])[0]
    assert row["state"] == "consumed" and row["ciphertext"] is None and row["iv"] is None

    again = anna.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"])})
    assert again.status_code == 410 and again.json()["error"] == "consumed"
    events = [e["type"] for e in query("SELECT type FROM events ORDER BY id")]
    assert events == ["created", "opened"]


def test_id_alone_is_not_enough(anna):
    """The id is in the web server's access log; without the #key nobody can see, burn or destroy the link."""
    link = make_link(anna)
    other = create_link({"v": 1, "s": "x"})
    for path in ("info", "reveal"):
        r = anna.api(f"/api/s/{link['id']}/{path}", {"probe": probe(other["k1"]), "auth": auth(other["k1"])})
        assert r.status_code == 404
    assert query("SELECT views, failures, state FROM links")[0][:] == (0, 0, "active")


def test_get_page_touches_nothing(anna):
    link = make_link(anna)
    r = anna.get(f"/s/{link['id']}")
    assert r.status_code == 200 and "Reveal secret" in r.text
    assert query("SELECT views, state FROM links")[0][:] == (0, "active")


def test_wrong_passphrase_does_not_use_up_a_view_and_destroys_after_five(anna):
    link = make_link(anna, passphrase="korrekt pferd")
    info = anna.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])}).json()
    assert info["passphrase"] is True and info["kdf_iter"] == 100_000

    for left in (4, 3, 2, 1):
        r = anna.api(f"/api/s/{link['id']}/reveal",
                       {"probe": probe(link["k1"]), "auth": auth(link["k1"], "wrong", info["salt"])})
        assert r.status_code == 403 and r.json()["attempts_left"] == left
    ok = anna.api(f"/api/s/{link['id']}/reveal",
                    {"probe": probe(link["k1"]), "auth": auth(link["k1"], "korrekt pferd", info["salt"])})
    assert ok.status_code == 200
    assert decrypt(link["k1"], ok.json()["ciphertext"], ok.json()["iv"], "korrekt pferd", info["salt"])["s"]


def test_fifth_wrong_passphrase_destroys(anna):
    link = make_link(anna, passphrase="geheim")
    salt = anna.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])}).json()["salt"]
    for _ in range(5):
        r = anna.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"], "nope", salt)})
    assert r.status_code == 410 and r.json()["error"] == "destroyed"
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("destroyed", None)


def test_several_views(anna):
    link = make_link(anna, views=2)
    for last in (False, True):
        r = anna.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"])})
        assert r.status_code == 200 and r.json()["last"] is last
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("consumed", None)


def test_expired_link_is_wiped_on_access(anna):
    link = make_link(anna)
    from nxsecrets.db import connect
    conn = connect()
    conn.execute("UPDATE links SET expires_at = ?", (iso(utcnow().replace(year=2020)),))
    conn.close()
    r = anna.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])})
    assert r.status_code == 410 and r.json()["error"] == "expired"
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("expired", None)


def test_creating_links_needs_sign_in(client):
    link = create_link({"v": 1, "s": "x"})
    r = client.api("/api/secrets", {"links": [link["body"]], "hours": 24, "max_views": 1})
    assert r.status_code == 401
    assert client.post("/api/anon/secrets", json={}).status_code in (404, 405)   # no anonymous links on the station
