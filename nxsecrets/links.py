"""Dashboard for signed-in users: their links, details with activity, revoke, extend."""
import json
from datetime import timedelta

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from .api import end_link, event
from .config import settings
from .db import db
from .i18n import _
from .pages import page_user, render
from .util import iso, now_iso, parse_iso, utcnow
from .web import check_csrf

router = APIRouter()

KIND_LABELS = {
    "password": "Password", "initial": "Initial account password", "passphrase": "Passphrase", "pin": "PIN",
    "wifi": "Wi-Fi (WPA2/3)", "apikey": "API key / token", "hex": "Hex key", "b64": "Base64 key", "uuid": "UUID v4",
    "jwt": "JWT / HMAC secret", "django": "Django SECRET_KEY", "laravel": "Laravel APP_KEY", "wordpress": "WordPress salts",
    "backup": "Backup codes", "totp": "TOTP seed", "own": "Text or note to share",
}


def _redirect(url):
    return RedirectResponse(url, status_code=303)


def status_of(share, links) -> tuple[str, str]:
    """(css class, text) for a share, from its links."""
    states = [lk["state"] for lk in links]
    views = sum(lk["views"] for lk in links)
    if "active" in states:
        if views == 0:
            return "active", _("Waiting")
        if len(links) > 1:
            return "partial", _("{n} of {m} opened", n=sum(1 for lk in links if lk["views"]), m=len(links))
        return "partial", _("{n} of {m} views", n=views, m=links[0]["max_views"])
    if share["revoked_at"] or "revoked" in states:
        return "revoked", _("Revoked")
    if "destroyed" in states:
        return "revoked", _("Destroyed")
    if all(s == "consumed" for s in states):
        return "viewed", _("Opened")
    if views == 0:
        return "expired", _("Expired unopened")
    return "expired", _("Expired")


def _relative(iso_value: str) -> str:
    delta = parse_iso(iso_value) - utcnow()
    secs = delta.total_seconds()
    if secs <= 0:
        return _("expired")
    if secs < 3600:
        return _("in {n} min", n=max(1, int(secs // 60)))
    if secs < 48 * 3600:
        return _("in {n} h", n=int(secs // 3600))
    return _("in {n} days", n=int(secs // 86400))


@router.get("/links")
def dashboard(request: Request, tab: str = "active", q: str = ""):
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return _redirect("/login?next=/links")
        uid = user["user_id"]
        shares = conn.execute("SELECT * FROM shares WHERE user_id = ? ORDER BY created_at DESC", (uid,)).fetchall()
        links = conn.execute("SELECT l.share_id, l.recipient, l.state, l.views, l.max_views FROM links l JOIN shares s ON s.id = l.share_id WHERE s.user_id = ?",
                             (uid,)).fetchall()
        since = iso(utcnow() - timedelta(days=30))
        opened_30 = conn.execute("SELECT COUNT(*) FROM events e JOIN shares s ON s.id = e.share_id WHERE s.user_id = ? AND e.type = 'opened' AND e.at >= ?",
                                 (uid, since)).fetchone()[0]
        expired_unopened = conn.execute("SELECT COUNT(*) FROM links l JOIN shares s ON s.id = l.share_id WHERE s.user_id = ? AND l.state = 'expired' AND l.views = 0 AND l.ended_at >= ?",
                                        (uid, since)).fetchone()[0]
    by_share: dict[int, list] = {}
    for lk in links:
        by_share.setdefault(lk["share_id"], []).append(lk)
    soon = iso(utcnow() + timedelta(hours=24))
    rows, counts = [], {"active": 0, "ended": 0, "all": 0}
    needle = q.strip().lower()
    for sh in shares:
        lks = by_share.get(sh["id"], [])
        if not lks:
            continue
        active = sh["closed_at"] is None
        counts["all"] += 1
        counts["active" if active else "ended"] += 1
        recipients = [lk["recipient"] for lk in lks if lk["recipient"]]
        if needle and needle not in (sh["label"] or "").lower() and not any(needle in r for r in recipients):
            continue
        if (tab == "active" and not active) or (tab == "ended" and active):
            continue
        css, text = status_of(sh, lks)
        rows.append({
            "share": sh, "status_css": css, "status": text, "recipients": recipients, "count": len(lks),
            "views": sum(lk["views"] for lk in lks), "max_views": sum(lk["max_views"] for lk in lks),
            "expires_rel": _relative(sh["expires_at"]) if active else "", "soon": active and sh["expires_at"] <= soon,
            "kind": _(KIND_LABELS.get(sh["kind"] or "", "Secret")),
        })
    stats = {
        "active": counts["active"], "opened_30": opened_30, "expired_unopened": expired_unopened,
        "soon": sum(1 for r in rows if r["soon"]) if tab == "active" and not needle else
        sum(1 for sh in shares if sh["closed_at"] is None and sh["expires_at"] <= soon),
    }
    return render(request, "links.html", user=user, nav="links", rows=rows, counts=counts, tab=tab, q=q, stats=stats)


def _own_share(conn, user, share_id: int):
    return conn.execute("SELECT * FROM shares WHERE id = ? AND user_id = ?", (share_id, user["user_id"])).fetchone()


EVENT_TEXT = {
    "created": "Created", "mailed": "Sent by e-mail to {detail}", "opened": "Opened", "failed": "Wrong passphrase",
    "destroyed": "Deleted after too many wrong passphrases", "revoked": "Revoked", "expired": "Expired",
    "extended": "Validity extended to {detail}",
}


@router.get("/links/{share_id}")
def detail(request: Request, share_id: int):
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return _redirect(f"/login?next=/links/{share_id}")
        share = _own_share(conn, user, share_id)
        if share is None:
            return render(request, "error.html", user=user, status_code=404, message=_("This link doesn't exist or isn't yours."))
        links = conn.execute("SELECT id, recipient, state, views, max_views, last_view_at, ended_at, mailed_at FROM links WHERE share_id = ? ORDER BY rowid",
                             (share_id,)).fetchall()
        events = conn.execute("SELECT * FROM events WHERE share_id = ? ORDER BY id DESC", (share_id,)).fetchall()
    recipient_of = {lk["id"]: lk["recipient"] for lk in links}
    timeline = []
    for ev in events:
        if ev["type"] == "created" and len(links) > 1 and ev["link_id"] != links[0]["id"]:
            continue   # one "created" entry per share is enough
        text = _(EVENT_TEXT.get(ev["type"], ev["type"]), detail=ev["detail"] or "")
        # Name the recipient where the entry is about one link; "mailed" already names the address.
        who = recipient_of.get(ev["link_id"]) if ev["type"] in ("opened", "failed", "revoked", "destroyed", "expired") else None
        if ev["type"] == "opened" and ev["detail"]:
            info = json.loads(ev["detail"])
            if info.get("of", 1) > 1:
                text += f" ({info['view']}/{info['of']})"
        meta = [ev["at"]]
        if ev["zone"]:
            meta.append(_("Charité/BIH network") if ev["zone"] == "internal" else _("outside the Charité/BIH network"))
        if ev["type"] in ("opened", "failed"):
            meta.append(ev["browser"] or _("unknown browser"))
        timeline.append({"type": ev["type"], "text": text, "who": who, "at": ev["at"], "meta": meta[1:]})
    css, text = status_of(share, links)
    max_until = parse_iso(share["created_at"]) + timedelta(hours=settings.user_max_hours)
    return render(request, "link_detail.html", user=user, nav="links", share=share, links=links, timeline=timeline,
                  status_css=css, status=text, kind=_(KIND_LABELS.get(share["kind"] or "", "Secret")),
                  can_extend=share["closed_at"] is None and parse_iso(share["expires_at"]) < max_until,
                  max_until=iso(max_until))


@router.post("/links/{share_id}/revoke")
def revoke(request: Request, share_id: int, link_id: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return _redirect("/login")
        share = _own_share(conn, user, share_id)
        if share is None:
            return _redirect("/links")
        rows = conn.execute("SELECT id FROM links WHERE share_id = ? AND state = 'active' AND (? = '' OR id = ?)",
                            (share_id, link_id, link_id)).fetchall()
        for row in rows:
            end_link(conn, row["id"], "revoked")
            event(conn, share_id, row["id"], "revoked")
        if not link_id:
            conn.execute("UPDATE shares SET revoked_at = ? WHERE id = ?", (now_iso(), share_id))
    return _redirect(f"/links/{share_id}?done=revoked")


@router.post("/links/{share_id}/extend")
def extend(request: Request, share_id: int, hours: int = Form(...), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return _redirect("/login")
        share = _own_share(conn, user, share_id)
        if share is None or share["closed_at"] is not None or hours not in (24, 72, 168):
            return _redirect(f"/links/{share_id}")
        cap = parse_iso(share["created_at"]) + timedelta(hours=settings.user_max_hours)
        new = min(parse_iso(share["expires_at"]) + timedelta(hours=hours), cap)
        conn.execute("UPDATE shares SET expires_at = ? WHERE id = ?", (iso(new), share_id))
        conn.execute("UPDATE links SET expires_at = ? WHERE share_id = ? AND state = 'active'", (iso(new), share_id))
        event(conn, share_id, None, "extended", detail=iso(new))
    return _redirect(f"/links/{share_id}?done=extended")
