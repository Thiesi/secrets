"""Admin area: figures, accounts, abuse switch, audit export. Admins can't read secrets either.

Who is an admin follows the login service (the secrets-admin grant), refreshed at every sign-in."""
import csv
import io
import re
from datetime import timedelta
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from .api import end_link, event
from .db import db
from .i18n import _
from .pages import page_user, render
from .util import LINK_ID_RE, iso, now_iso, show_address, utcnow
from .web import check_csrf

router = APIRouter()


def _admin(conn, request):
    user = page_user(conn, request)
    return user if user and user["is_admin"] else None


def _audit(conn, actor, action, target=None, detail=None):
    conn.execute("INSERT INTO audit (at, actor_id, action, target, detail) VALUES (?,?,?,?,?)",
                 (now_iso(), actor["user_id"], action, target, detail))


def _forbidden(request, user):
    return render(request, "error.html", user=user, status_code=403, message=_("This page is for administrators."))


@router.get("/admin")
def admin_home(request: Request, q: str = "", notice=None):
    with db() as conn:
        user = _admin(conn, request)
        if user is None:
            return _forbidden(request, page_user(conn, request))
        week = iso(utcnow() - timedelta(days=7))
        one = lambda sql, *a: conn.execute(sql, a).fetchone()[0]  # noqa: E731
        stats = {
            "users": one("SELECT COUNT(*) FROM users"),
            "disabled": one("SELECT COUNT(*) FROM users WHERE disabled_at IS NOT NULL"),
            "active": one("SELECT COUNT(*) FROM links WHERE state = 'active'"),
            "mails_7d": one("SELECT COUNT(*) FROM events WHERE type = 'mailed' AND at >= ?", week),
            "opened_7d": one("SELECT COUNT(*) FROM events WHERE type = 'opened' AND at >= ?", week),
            "failed_7d": one("SELECT COUNT(*) FROM events WHERE type IN ('failed', 'destroyed') AND at >= ?", week),
            "created_7d": one("SELECT COUNT(*) FROM events WHERE type = 'created' AND at >= ?", week),
        }
        needle = f"%{q.strip().lower()}%"
        accounts = conn.execute(
            "SELECT id, email, name, is_admin, created_at, last_login_at, disabled_at, disabled_reason,"
            " (SELECT COUNT(*) FROM shares s WHERE s.user_id = users.id) AS shares"
            " FROM users WHERE ? = '%%' OR lower(email) LIKE ? OR lower(name) LIKE ? ORDER BY created_at DESC LIMIT 200",
            (needle, needle, needle),
        ).fetchall()
    notice = notice or admin_message(request)
    return render(request, "admin.html", user=user, nav="admin", stats=stats, accounts=accounts, q=q, notice=notice)


@router.post("/admin/disable-link")
def disable_link(request: Request, link: str = Form(""), csrf: str = Form("")):
    """Abuse switch: disable a reported link by URL or id. The key part (#...) isn't needed and is ignored."""
    check_csrf(request, csrf)
    m = re.search(r"(?:/s/)?([A-Za-z0-9_-]{22})(?:#|$|\s)", link.strip() + " ")
    link_id = m.group(1) if m else ""
    with db() as conn:
        admin = _admin(conn, request)
        if admin is None:
            return _forbidden(request, None)
        row = conn.execute("SELECT l.id, l.share_id, l.state, u.email FROM links l JOIN shares s ON s.id = l.share_id"
                           " JOIN users u ON u.id = s.user_id WHERE l.id = ?", (link_id,)).fetchone() if LINK_ID_RE.fullmatch(link_id) else None
        if row is None:
            return RedirectResponse("/admin?msg=link_unknown", status_code=303)
        if row["state"] == "active":
            end_link(conn, row["id"], "revoked")
            event(conn, row["share_id"], row["id"], "revoked", detail="by an administrator")
        _audit(conn, admin, "disable_link", row["id"], f"creator: {row['email']}")
        creator = row["email"]
    return admin_home(request, notice=("ok", _("The link has been disabled and its secret deleted. Creator: {creator}", creator=show_address(creator))))


@router.post("/admin/users/{user_id}")
def user_action(request: Request, user_id: int, action: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        admin = _admin(conn, request)
        if admin is None:
            return _forbidden(request, None)
        target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if target is None:
            return RedirectResponse("/admin", status_code=303)
        if target["id"] == admin["user_id"] and action == "disable":
            return RedirectResponse("/admin?msg=not_yourself", status_code=303)
        if action == "disable":
            conn.execute("UPDATE users SET disabled_at = ?, disabled_reason = ? WHERE id = ?", (now_iso(), "disabled by an administrator", user_id))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        elif action == "enable":
            conn.execute("UPDATE users SET disabled_at = NULL, disabled_reason = NULL WHERE id = ?", (user_id,))
        else:
            return RedirectResponse("/admin", status_code=303)
        _audit(conn, admin, action, target["email"])
    return RedirectResponse(f"/admin?msg=done&q={quote(show_address(target['email']))}", status_code=303)


@router.get("/admin/audit.csv")
def audit_csv(request: Request):
    with db() as conn:
        admin = _admin(conn, request)
        if admin is None:
            return _forbidden(request, None)
        rows = conn.execute("SELECT a.at, u.email AS actor, a.action, a.target, a.detail FROM audit a"
                            " LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.id DESC").fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time (UTC)", "actor", "action", "target", "detail"])
    for r in rows:
        # Cells starting with = + - @ would be formulas in spreadsheet programs.
        w.writerow(["'" + str(v) if isinstance(v, str) and v[:1] in "=+-@" else v for v in r])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="secrets-audit-{now_iso()[:10]}.csv"'})


ADMIN_MESSAGES = {
    "link_unknown": ("error", "No link with this address or id was found."),
    "not_yourself": ("error", "You can't do that to your own account."),
    "done": ("ok", "Done."),
}


def admin_message(request: Request):
    code = request.query_params.get("msg", "")
    if code not in ADMIN_MESSAGES:
        return None
    kind, text = ADMIN_MESSAGES[code]
    return kind, _(text)
