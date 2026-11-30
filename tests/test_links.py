"""One-time links: create, info, reveal, burn, passphrase, limits, expiry."""
from bihsecrets.util import iso, utcnow
from client_crypto import auth, create_link, decrypt, probe
from conftest import query


def anon_create(client, payload=None, passphrase=None, hours=24):
    link = create_link(payload or {"v": 1, "s": "t7#Kq2vR!mZ9wPc4", "k": "password"}, passphrase)
    r = client.api("/api/anon/secrets", {"link": link["body"], "hours": hours, "kind": "password"})
    assert r.status_code == 200, r.text
    return link


def test_full_cycle_burns_after_one_view(client):
    link = anon_create(client)
    info = client.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])})
    assert info.status_code == 200
    assert info.json()["views_left"] == 1 and info.json()["passphrase"] is False and info.json()["sender"] is None

    r = client.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"]), "zone": "internal"})
    assert r.status_code == 200
    data = r.json()
    assert data["last"] is True
    assert decrypt(link["k1"], data["ciphertext"], data["iv"])["s"] == "t7#Kq2vR!mZ9wPc4"

    # The ciphertext is gone from the database.
    row = query("SELECT state, ciphertext, iv FROM links WHERE id = ?", link["id"])[0]
    assert row["state"] == "consumed" and row["ciphertext"] is None and row["iv"] is None

    again = client.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"])})
    assert again.status_code == 410 and again.json()["error"] == "consumed"
    events = [e["type"] for e in query("SELECT type FROM events ORDER BY id")]
    assert events == ["created", "opened"]
    assert query("SELECT zone FROM events WHERE type = 'opened'")[0]["zone"] == "internal"


def test_id_alone_is_not_enough(client):
    """The id is in b-gw's access log; without the #key nobody can see, burn or destroy the link."""
    link = anon_create(client)
    other = create_link({"v": 1, "s": "x"})
    for path in ("info", "reveal"):
        r = client.api(f"/api/s/{link['id']}/{path}", {"probe": probe(other["k1"]), "auth": auth(other["k1"])})
        assert r.status_code == 404
    assert query("SELECT views, failures, state FROM links")[0][:] == (0, 0, "active")


def test_get_page_touches_nothing(client):
    link = anon_create(client)
    r = client.get(f"/s/{link['id']}")
    assert r.status_code == 200 and "Reveal secret" in r.text
    assert query("SELECT views, state FROM links")[0][:] == (0, "active")


def test_wrong_passphrase_does_not_use_up_a_view_and_destroys_after_five(client):
    link = anon_create(client, passphrase="korrekt pferd")
    info = client.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])}).json()
    assert info["passphrase"] is True and info["kdf_iter"] == 100_000

    for left in (4, 3, 2, 1):
        r = client.api(f"/api/s/{link['id']}/reveal",
                       {"probe": probe(link["k1"]), "auth": auth(link["k1"], "wrong", info["salt"])})
        assert r.status_code == 403 and r.json()["attempts_left"] == left
    ok = client.api(f"/api/s/{link['id']}/reveal",
                    {"probe": probe(link["k1"]), "auth": auth(link["k1"], "korrekt pferd", info["salt"])})
    assert ok.status_code == 200
    assert decrypt(link["k1"], ok.json()["ciphertext"], ok.json()["iv"], "korrekt pferd", info["salt"])["s"]


def test_fifth_wrong_passphrase_destroys(client):
    link = anon_create(client, passphrase="geheim")
    salt = client.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])}).json()["salt"]
    for _ in range(5):
        r = client.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"], "nope", salt)})
    assert r.status_code == 410 and r.json()["error"] == "destroyed"
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("destroyed", None)


def test_anon_limits(client):
    link = create_link({"v": 1, "s": "x"})
    assert client.api("/api/anon/secrets", {"link": link["body"], "hours": 24 * 8}).status_code == 400
    with_mail = dict(link["body"], recipient="a@charite.de", k1=link["k1"])
    assert client.api("/api/anon/secrets", {"link": with_mail, "hours": 24}).status_code == 400
    too_big = dict(link["body"], ciphertext="A" * 30000)
    assert client.api("/api/anon/secrets", {"link": too_big, "hours": 24}).status_code == 422
    bad_iter = dict(link["body"], salt="A" * 22, kdf_iter=1000)
    assert client.api("/api/anon/secrets", {"link": bad_iter, "hours": 24}).status_code == 422


def test_anon_rate_limit(client):
    for _ in range(20):
        anon_create(client)
    link = create_link({"v": 1, "s": "x"})
    r = client.api("/api/anon/secrets", {"link": link["body"], "hours": 1})
    assert r.status_code == 429


def test_expired_link_is_wiped_on_access(client):
    link = anon_create(client)
    from bihsecrets.db import connect
    conn = connect()
    conn.execute("UPDATE links SET expires_at = ?", (iso(utcnow().replace(year=2020)),))
    conn.close()
    r = client.api(f"/api/s/{link['id']}/info", {"probe": probe(link["k1"])})
    assert r.status_code == 410 and r.json()["error"] == "expired"
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("expired", None)


def test_user_create_needs_sign_in(client):
    link = create_link({"v": 1, "s": "x"})
    r = client.api("/api/secrets", {"links": [link["body"]], "hours": 24, "max_views": 1})
    assert r.status_code == 401
