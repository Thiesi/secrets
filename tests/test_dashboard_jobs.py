"""Dashboard, revoke/extend, and the periodic jobs."""
from datetime import timedelta

from nxsecrets import jobs
from nxsecrets.db import connect
from nxsecrets.util import iso, utcnow
from client_crypto import auth, create_link, probe
from conftest import Client, query, sign_in
from test_signin import form


def share(client, recipients=("a@example.net", "b@example.net"), label="lab-mikroskop", notify_expire=True, hours=24):
    links = [create_link({"v": 1, "s": "pw"}) for _ in recipients]
    body = {"links": [dict(lk["body"], recipient=r) for lk, r in zip(links, recipients, strict=True)], "hours": hours, "max_views": 1,
            "mode": "personal" if len(recipients) > 1 else "single", "label": label, "kind": "password",
            "notify_open": False, "notify_expire": notify_expire}
    r = client.api("/api/secrets", body)
    assert r.status_code == 200, r.text
    return r.json()["share_id"], links


def sql(statement, *args):
    conn = connect()
    conn.execute(statement, args)
    conn.close()


def test_dashboard_lists_own_links_only(client, provider, outbox):
    sign_in(client, provider)
    share_id, _ = share(client)
    r = client.get("/links")
    assert r.status_code == 200 and "lab-mikroskop" in r.text and "2 recipients" in r.text
    assert client.get(f"/links/{share_id}").status_code == 200
    with Client() as other:
        sign_in(other, provider, email="bea@example.org", name="Bea Other")
        assert "lab-mikroskop" not in other.get("/links").text
        assert other.get(f"/links/{share_id}").status_code == 404
        assert form(other, f"/links/{share_id}/revoke", {}).status_code == 303
    assert query("SELECT COUNT(*) FROM links WHERE state = 'active'")[0][0] == 2


def test_revoke_one_recipient_then_all(client, provider, outbox):
    sign_in(client, provider)
    share_id, links = share(client)
    assert form(client, f"/links/{share_id}/revoke", {"link_id": links[0]["id"]}).status_code == 303
    states = dict(query("SELECT id, state FROM links"))
    assert states[links[0]["id"]] == "revoked" and states[links[1]["id"]] == "active"
    gone = client.api(f"/api/s/{links[0]['id']}/reveal", {"probe": probe(links[0]["k1"]), "auth": auth(links[0]["k1"])})
    assert gone.status_code == 410 and gone.json()["error"] == "revoked"
    form(client, f"/links/{share_id}/revoke", {})
    assert query("SELECT COUNT(*) FROM links WHERE ciphertext IS NOT NULL")[0][0] == 0
    assert query("SELECT closed_at IS NOT NULL FROM shares")[0][0] == 1


def test_extend_is_capped_at_the_maximum(client, provider, outbox):
    sign_in(client, provider)
    share_id, _ = share(client, hours=24 * 29)
    form(client, f"/links/{share_id}/extend", {"hours": "168"})
    row = query("SELECT created_at, expires_at FROM shares")[0]
    from nxsecrets.util import parse_iso
    assert parse_iso(row["expires_at"]) - parse_iso(row["created_at"]) <= timedelta(days=30, seconds=5)


def test_jobs_expire_notify_and_purge(client, provider, outbox):
    sign_in(client, provider)
    share(client, recipients=("x@example.net",))
    outbox.clear()
    sql("UPDATE links SET expires_at = ?", iso(utcnow() - timedelta(minutes=1)))
    result = jobs.run_all()
    assert result["expired"] == 1 and result["expiry_mails"] == 1
    assert "expired" in str(outbox[0]["Subject"]).lower() and "x@example.net" in outbox[0].get_content()
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("expired", None)
    assert jobs.run_all()["expiry_mails"] == 0          # only once

    sql("UPDATE shares SET closed_at = ?", iso(utcnow() - timedelta(days=91)))
    assert jobs.run_all()["shares"] == 1
    assert query("SELECT COUNT(*) FROM links")[0][0] == 0 and query("SELECT COUNT(*) FROM events")[0][0] == 0


def test_jobs_purge_stale_sign_ins_and_sessions(client, provider):
    client.get("/login", follow_redirects=False)            # a sign-in that was never finished
    sign_in(client, provider)
    sql("UPDATE logins SET expires_at = ?", iso(utcnow() - timedelta(minutes=1)))
    sql("UPDATE sessions SET expires_at = ?", iso(utcnow() - timedelta(minutes=1)))
    result = jobs.run_all()
    assert result["logins"] == 1 and result["sessions"] == 1
    assert client.get("/account", follow_redirects=False).status_code == 303
