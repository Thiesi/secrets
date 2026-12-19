"""Incoming page: browsers and their keys, mailed links for the recipient, and who gets to see what."""
import re

import pytest

from client_crypto import auth, create_link, decrypt, new_device, probe, unwrap_key, wrap_key
from conftest import Client, query, sign_in
from nxsecrets import cli
from nxsecrets.config import settings
from nxsecrets.db import MIGRATIONS, connect, db
from nxsecrets.jobs import run_all

KIM = "kim@example.org"


@pytest.fixture
def kim(provider):
    """A second member, in their own browser, set up for Incoming."""
    with Client("203.0.113.8") as c:
        sign_in(c, provider, email=KIM, name="Kim Park")
        c.device = register(c)
        yield c


def register(client) -> dict:
    device = new_device()
    r = client.api("/api/device", {"id": device["id"], "key": device["key"]})
    assert r.status_code == 200, r.text
    return device


def keys_for(client, *addresses) -> dict:
    r = client.api("/api/keys", {"addresses": list(addresses)})
    assert r.status_code == 200, r.text
    return r.json()["devices"]


def send(client, to=KIM, mail=True, views=1, passphrase=None, label="private note", wrap_for=None):
    """What generate-page.js does for one recipient."""
    link = create_link({"v": 1, "s": "t7#Kq2vR", "m": "hi"}, passphrase)
    devices = wrap_for if wrap_for is not None else keys_for(client, to).get(to, [])
    body = {**link["body"], "recipient": to, "k1": link["k1"] if mail else None, "keys": [wrap_key(link["k1"], link["id"], d) for d in devices]}
    r = client.api("/api/secrets", {"links": [body], "hours": 24, "max_views": views, "label": label})
    assert r.status_code == 200, r.text
    return link


def waiting(client) -> list:
    r = client.api("/api/incoming", {})
    assert r.status_code == 200, r.text
    return r.json()["items"]


def test_open_without_the_mail(anna, kim, outbox):
    link = send(anna)
    [item] = waiting(kim)
    assert item["id"] == link["id"] and item["views_left"] == 1 and item["salt"] is None
    assert item["sender"] == {"name": "Anna Müller", "email": "anna@example.org"}
    k1 = unwrap_key(item["key"], item["id"], kim.device)
    assert k1 == link["k1"]
    r = kim.api(f"/api/s/{item['id']}/reveal", {"probe": probe(k1), "auth": auth(k1)}).json()
    assert decrypt(k1, r["ciphertext"], r["iv"])["s"] == "t7#Kq2vR"
    assert waiting(kim) == []
    assert query("SELECT COUNT(*) FROM link_keys")[0][0] == 0      # gone together with the ciphertext
    assert len(outbox) == 1                                        # the mail still goes out


def test_server_never_holds_the_key(anna, kim, outbox):
    """Neither k1 nor anything that opens it without the browser's private key is in the database."""
    link = send(anna)
    from nxsecrets.util import b64u_decode
    raw = b64u_decode(link["k1"])
    for (table,) in query("SELECT name FROM sqlite_master WHERE type = 'table'"):
        for row in query(f"SELECT * FROM {table}"):
            for value in row:
                assert not (isinstance(value, bytes) and raw in value) and not (isinstance(value, str) and link["k1"] in value)


def test_label_stays_with_the_sender(anna, kim, outbox):
    send(anna, label="Kim, for the old server")
    assert "old server" not in kim.api("/api/incoming", {}).text


def test_only_the_addressee_sees_it(anna, kim, outbox, provider):
    send(anna)
    assert waiting(anna) == []
    with Client("203.0.113.9") as eve:
        sign_in(eve, provider, email="eve@example.org", name="Eve")
        register(eve)
        assert waiting(eve) == []


def test_keys_for_others_are_dropped(anna, kim, outbox, provider):
    with Client("203.0.113.9") as eve:
        sign_in(eve, provider, email="eve@example.org", name="Eve")
        theirs = register(eve)
    send(anna, wrap_for=[kim.device, theirs])
    assert [r[0] for r in query("SELECT device_id FROM link_keys")] == [kim.device["id"]]


def test_link_not_mailed_is_not_listed(anna, kim, outbox):
    """"Create link only" with an address: the sender passes the link on, so it doesn't show up by itself."""
    send(anna, mail=False)
    assert waiting(kim) == [] and query("SELECT COUNT(*) FROM link_keys")[0][0] == 0


def test_sent_before_this_browser_was_set_up(anna, outbox, provider):
    link = send(anna)
    with Client("203.0.113.8") as kim:
        sign_in(kim, provider, email=KIM, name="Kim Park")
        register(kim)
        [item] = waiting(kim)
        assert item["id"] == link["id"] and item["key"] is None


def test_every_browser_gets_its_own_key(anna, kim, outbox, provider):
    with Client("203.0.113.8") as phone:
        sign_in(phone, provider, email=KIM, name="Kim Park")
        phone.device = register(phone)
        link = send(anna)
        for c in (kim, phone):
            [item] = waiting(c)
            assert unwrap_key(item["key"], item["id"], c.device) == link["k1"]


def test_shared_link_for_several(anna, kim, outbox):
    link = create_link({"v": 1, "s": "x"})
    both = ["nobody@example.com", KIM]
    devices = keys_for(anna, *both)
    assert list(devices) == [KIM]                                  # people without Secrets are just left out
    body = {**link["body"], "keys": [wrap_key(link["k1"], link["id"], d) for d in devices[KIM]]}
    r = anna.api("/api/secrets", {"links": [body], "hours": 24, "max_views": 2, "mode": "shared",
                                  "shared_recipients": both, "shared_k1": link["k1"]})
    assert r.status_code == 200, r.text
    [item] = waiting(kim)
    assert unwrap_key(item["key"], item["id"], kim.device) == link["k1"] and item["views_left"] == 2


def test_revoked_and_expired_are_not_listed(anna, kim, outbox):
    first, second = send(anna), send(anna)
    share = query("SELECT share_id FROM links WHERE id = ?", first["id"])[0][0]
    anna.post(f"/links/{share}/revoke", data={"csrf": anna.csrf()})
    assert [i["id"] for i in waiting(kim)] == [second["id"]]
    with db() as conn:
        conn.execute("UPDATE links SET expires_at = '2020-01-01T00:00:00Z' WHERE id = ?", (second["id"],))
    assert waiting(kim) == []
    run_all()
    assert query("SELECT COUNT(*) FROM link_keys")[0][0] == 0


def test_signed_in_only(client):
    assert client.get("/incoming", follow_redirects=False).headers["location"] == "/login?next=/incoming"
    device = new_device()
    for path, body in (("/api/incoming", {}), ("/api/keys", {"addresses": [KIM]}), ("/api/device", {"id": device["id"], "key": device["key"]})):
        assert client.api(path, body).status_code == 401
        assert client.post(path, json=body).status_code == 403     # no CSRF token


def test_waiting_page_does_not_keep_the_session_alive(kim):
    with db() as conn:
        conn.execute("UPDATE sessions SET last_seen_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 hour')")
    before = query("SELECT last_seen_at FROM sessions")[0][0]
    waiting(kim)
    assert query("SELECT last_seen_at FROM sessions")[0][0] == before
    kim.get("/incoming")
    assert query("SELECT last_seen_at FROM sessions")[0][0] > before
    with db() as conn:
        conn.execute("UPDATE sessions SET last_seen_at = '2020-01-01T00:00:00Z'")
    assert kim.api("/api/incoming", {}).status_code == 401


def test_device_belongs_to_one_account(anna, kim):
    r = anna.api("/api/device", {"id": kim.device["id"], "key": kim.device["key"]})
    assert r.status_code == 409
    other = new_device()
    assert kim.api("/api/device", {"id": kim.device["id"], "key": other["key"]}).status_code == 409
    assert kim.api("/api/device", {"id": kim.device["id"], "key": kim.device["key"]}).status_code == 200
    assert kim.api("/api/device", {"id": other["id"], "key": "AAAA"}).status_code == 422


def test_remove_a_browser(anna, kim, outbox, provider):
    with Client("203.0.113.8") as lost:
        sign_in(lost, provider, email=KIM, name="Kim Park")
        lost.device = register(lost)
        send(anna)
        page = kim.get("/account").text
        assert f'value="{lost.device["id"]}"' in page and f'value="{kim.device["id"]}"' not in page
        anna.post("/account/devices/remove", data={"csrf": anna.csrf(), "device": lost.device["id"]})    # not Anna's
        kim.post("/account/devices/remove", data={"csrf": kim.csrf(), "device": kim.device["id"]})       # not the one in use
        assert query("SELECT COUNT(*) FROM devices")[0][0] == 2
        r = kim.post("/account/devices/remove", data={"csrf": kim.csrf(), "device": lost.device["id"]})
        assert "has been removed" in r.text
        assert lost.api("/api/incoming", {}).status_code == 401    # signed out as well
        assert [r[0] for r in query("SELECT device_id FROM link_keys")] == [kim.device["id"]]
        assert len(keys_for(anna, KIM)[KIM]) == 1


def test_number_of_browsers_is_limited(anna, kim, monkeypatch):
    monkeypatch.setattr(settings, "max_devices", 3)
    latest = [register(kim)["id"] for _ in range(4)][-1]
    ids = {d["id"] for d in keys_for(anna, KIM)[KIM]}
    assert len(ids) == 3 and latest in ids


def test_unused_browsers_are_forgotten(kim):
    with db() as conn:
        conn.execute("UPDATE devices SET last_seen_at = '2020-01-01T00:00:00Z'")
    run_all()
    assert query("SELECT COUNT(*) FROM devices")[0][0] == 0
    assert query("SELECT device_id FROM sessions")[0][0] is None
    assert '<meta name="device" content="">' in kim.get("/incoming").text     # so the page registers it again


def test_key_lookups_are_limited(anna, monkeypatch):
    monkeypatch.setattr(settings, "limit_key_lookups_per_user_hour", 3)
    assert anna.api("/api/keys", {"addresses": ["a@x.org", "b@x.org"]}).status_code == 200
    assert anna.api("/api/keys", {"addresses": ["c@x.org", "d@x.org"]}).status_code == 429


def test_disabled_accounts_have_no_keys(anna, kim):
    cli.main(["disable", KIM])
    assert keys_for(anna, KIM) == {}


def test_backup_has_no_link_keys(anna, kim, outbox, tmp_path):
    import contextlib
    import sqlite3
    send(anna)
    out = tmp_path / "b.sqlite"
    assert cli.main(["backup", str(out)]) == 0
    with contextlib.closing(sqlite3.connect(out)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM link_keys").fetchone()[0] == 0
    assert query("SELECT COUNT(*) FROM link_keys")[0][0] == 1


def test_key_setup_runs_on_signed_in_pages_only(anna, client, provider):
    page = anna.get("/links").text
    assert re.search(r'<meta name="key-slot" content="[0-9a-f]{32}">', page) and "device-setup.js" in page
    with Client() as visitor:
        assert "device-setup.js" not in visitor.get("/").text
    assert "device-setup.js" not in anna.get("/s/AAAAAAAAAAAAAAAAAAAAAA").text     # the recipient page stays as it is


def test_migration_lists_links_mailed_before_the_update(tmp_path):
    """Version 2 database with a mailed link: it shows up on the Incoming page after the update."""
    import contextlib

    from nxsecrets.db import migrate
    path = str(tmp_path / "old.db")
    with contextlib.closing(connect(path)) as conn:
        for script in MIGRATIONS[:2]:
            conn.executescript(script)
        conn.executescript("""
            PRAGMA user_version = 2;
            INSERT INTO users (id, sub, email, name, created_at) VALUES (1, 's', 'anna@example.org', 'Anna', 'x');
            INSERT INTO shares (id, user_id, mode, max_views, created_at, expires_at) VALUES (1, 1, 'shared', 1, 'x', 'x');
            INSERT INTO links (id, share_id, probe_hash, auth_hash, max_views, created_at, expires_at) VALUES ('L', 1, x'00', x'00', 1, 'x', 'x');
            INSERT INTO events (share_id, link_id, at, type, detail) VALUES (1, 'L', 't', 'mailed', 'kim@example.org'), (1, 'L', 't', 'created', NULL);
        """)
    migrate(path)
    with contextlib.closing(connect(path)) as conn:
        assert [tuple(r) for r in conn.execute("SELECT recipient, link_id, at FROM deliveries")] == [(KIM, "L", "t")]
