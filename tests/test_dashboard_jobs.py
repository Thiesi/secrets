"""Dashboard, revoke/extend, and the periodic jobs."""
from datetime import timedelta

from bihsecrets import jobs
from bihsecrets.db import connect
from bihsecrets.util import iso, utcnow
from client_crypto import auth, create_link, probe
from conftest import Client, query
from test_accounts import form, register


def share(client, recipients=("a@charite.de", "b@charite.de"), label="lab-mikroskop", notify_expire=True, hours=24):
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


def test_dashboard_lists_own_links_only(client, outbox):
    register(client, outbox)
    share_id, _ = share(client)
    r = client.get("/links")
    assert r.status_code == 200 and "lab-mikroskop" in r.text and "2 recipients" in r.text
    assert client.get(f"/links/{share_id}").status_code == 200
    with Client() as other:
        register(other, outbox, email="b.other@charite.de", name="Bea Other")
        assert "lab-mikroskop" not in other.get("/links").text
        assert other.get(f"/links/{share_id}").status_code == 404
        assert form(other, f"/links/{share_id}/revoke", {}).status_code == 303
    assert query("SELECT COUNT(*) FROM links WHERE state = 'active'")[0][0] == 2


def test_revoke_one_recipient_then_all(client, outbox):
    register(client, outbox)
    share_id, links = share(client)
    assert form(client, f"/links/{share_id}/revoke", {"link_id": links[0]["id"]}).status_code == 303
    states = dict(query("SELECT id, state FROM links"))
    assert states[links[0]["id"]] == "revoked" and states[links[1]["id"]] == "active"
    gone = client.api(f"/api/s/{links[0]['id']}/reveal", {"probe": probe(links[0]["k1"]), "auth": auth(links[0]["k1"])})
    assert gone.status_code == 410 and gone.json()["error"] == "revoked"
    form(client, f"/links/{share_id}/revoke", {})
    assert query("SELECT COUNT(*) FROM links WHERE ciphertext IS NOT NULL")[0][0] == 0
    assert query("SELECT closed_at IS NOT NULL FROM shares")[0][0] == 1


def test_extend_is_capped_at_the_maximum(client, outbox):
    register(client, outbox)
    share_id, _ = share(client, hours=24 * 29)
    form(client, f"/links/{share_id}/extend", {"hours": "168"})
    row = query("SELECT created_at, expires_at FROM shares")[0]
    from bihsecrets.util import parse_iso
    assert parse_iso(row["expires_at"]) - parse_iso(row["created_at"]) <= timedelta(days=30, seconds=5)


def test_jobs_expire_notify_and_purge(client, outbox):
    register(client, outbox)
    share(client, recipients=("x@charite.de",))
    outbox.clear()
    sql("UPDATE links SET expires_at = ?", iso(utcnow() - timedelta(minutes=1)))
    result = jobs.run_all()
    assert result["expired"] == 1 and result["expiry_mails"] == 1
    assert "expired" in str(outbox[0]["Subject"]).lower() and "x@charite.de" in outbox[0].get_content()
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("expired", None)
    assert jobs.run_all()["expiry_mails"] == 0          # only once

    sql("UPDATE shares SET closed_at = ?", iso(utcnow() - timedelta(days=91)))
    assert jobs.run_all()["shares"] == 1
    assert query("SELECT COUNT(*) FROM links")[0][0] == 0 and query("SELECT COUNT(*) FROM events")[0][0] == 0


def test_unconfirmed_accounts_are_deleted_after_a_week(client, outbox):
    register(client, outbox, verify=False)
    sql("UPDATE users SET created_at = ?", iso(utcnow() - timedelta(days=8)))
    assert jobs.run_all()["unconfirmed_users"] == 1


def test_yearly_reconfirmation(client, outbox):
    register(client, outbox)
    outbox.clear()
    sql("UPDATE users SET confirmed_until = ?", iso(utcnow() - timedelta(days=1)))
    assert jobs.run_all()["asked"] == 1
    assert "/reconfirm/" in outbox[-1].get_content()
    # No answer within the grace period: disabled, signed out.
    sql("UPDATE users SET reconfirm_sent_at = ?", iso(utcnow() - timedelta(days=31)))
    assert jobs.run_all()["disabled"] == 1
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_reconfirm_link_extends(client, outbox):
    register(client, outbox)
    sql("UPDATE users SET confirmed_until = ?", iso(utcnow() - timedelta(days=1)))
    jobs.run_all()
    import re
    token = re.search(r"/reconfirm/([A-Za-z0-9_-]+)", outbox[-1].get_content()).group(1)
    assert client.get(f"/reconfirm/{token}", follow_redirects=False).status_code == 303
    assert query("SELECT confirmed_until > ? FROM users", iso(utcnow() + timedelta(days=300)))[0][0] == 1
