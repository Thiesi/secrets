"""Admin area: access, abuse switch, account actions, audit export."""
from client_crypto import auth, create_link, probe
from conftest import Client, query
from test_accounts import form, register
from test_links import anon_create


def make_admin(email="a.mueller@bih-charite.de"):
    from bihsecrets.cli import main
    assert main(["make-admin", email]) == 0


def test_admin_needs_the_role(client, outbox):
    assert client.get("/admin").status_code == 403
    register(client, outbox)
    assert client.get("/admin").status_code == 403
    make_admin()
    r = client.get("/admin")
    assert r.status_code == 200 and "a.mueller@bih-charite.de" in r.text


def test_abuse_switch_disables_link_by_url(client, outbox):
    register(client, outbox)
    make_admin()
    with Client() as anon:
        link = anon_create(anon)
    r = form(client, "/admin/disable-link", {"link": f"https://secrets.bihealth.org/s/{link['id']}#{link['k1']}"})
    assert r.status_code == 200 and "anonymous" in r.text
    assert query("SELECT state, ciphertext FROM links")[0][:] == ("revoked", None)
    gone = client.api(f"/api/s/{link['id']}/reveal", {"probe": probe(link["k1"]), "auth": auth(link["k1"])})
    assert gone.status_code == 410
    assert query("SELECT action FROM audit WHERE action = 'disable_link'")


def test_disable_account_and_audit_csv(client, outbox):
    register(client, outbox)
    make_admin()
    with Client() as bea:
        register(bea, outbox, email="b.other@charite.de", name="=HYPERLINK(1)")
        uid = query("SELECT id FROM users WHERE email = 'b.other@charite.de'")[0][0]
        assert form(client, f"/admin/users/{uid}", {"action": "disable"}).status_code == 303
        assert bea.get("/account", follow_redirects=False).status_code == 303     # signed out
    own = query("SELECT id FROM users WHERE email = 'a.mueller@bih-charite.de'")[0][0]
    assert "msg=not_yourself" in form(client, f"/admin/users/{own}", {"action": "disable"}).headers["location"]
    csv_text = client.get("/admin/audit.csv").text
    assert "disable" in csv_text and "b.other@charite.de" in csv_text


def test_link_created_by_account_shows_creator(client, outbox):
    register(client, outbox)
    make_admin()
    lk = create_link({"v": 1, "s": "x"})
    client.api("/api/secrets", {"links": [lk["body"]], "hours": 1, "max_views": 1})
    r = form(client, "/admin/disable-link", {"link": lk["id"]})
    assert "a.mueller@bih-charite.de" in r.text
