"""
Sign-in through the station's login service, sign-out, and the account page.

There are no local passwords: the login service establishes who someone is (including two-step sign-in),
and its service grant decides who may use the app. The app keeps the subject, address and name it was given,
the language, and its own sessions.
"""
import logging
from datetime import timedelta

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, oidc, throttle
from .config import settings
from .db import db
from .i18n import _
from .pages import page_user, render
from .util import iso, now_iso, sha256_hex, utcnow
from .web import SESSION_COOKIE, browser_family, check_csrf, client_ip

logger = logging.getLogger("nxsecrets.accounts")
router = APIRouter()

LOGIN_COOKIE = ("__Host-" if settings.cookie_secure else "") + "secrets_login"
LOGIN_MINUTES = 15


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _safe_next(target: str | None) -> str:
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


def _set_session(resp, sid: str) -> None:
    resp.set_cookie(SESSION_COOKIE, sid, max_age=settings.session_max_days * 24 * 3600, httponly=True,
                    secure=settings.cookie_secure, samesite="lax", path="/")


def _audit(conn, actor_id, action, target=None, detail=None):
    conn.execute("INSERT INTO audit (at, actor_id, action, target, detail) VALUES (?,?,?,?,?)",
                 (now_iso(), actor_id, action, target, detail))


def _dev_login() -> bool:
    """Development without the login service: a local form stands in for it."""
    return settings.dev_mode and not settings.oidc_client_secret


def _signed_in(request: Request, conn, user_row, id_token: str | None, target: str):
    if user_row["disabled_at"]:
        return render(request, "error.html", status_code=403,
                      message=_("This account is disabled in Secrets. Please contact {c}.", c=settings.contact_email))
    if not user_row["lang"]:
        conn.execute("UPDATE users SET lang = ? WHERE id = ?", (request.state.lang, user_row["id"]))
    sid = auth.create_session(conn, user_row["id"], browser_family(request.headers.get("user-agent")), id_token)
    resp = _redirect(target)
    _set_session(resp, sid)
    resp.delete_cookie(LOGIN_COOKIE, path="/", secure=settings.cookie_secure, httponly=True)
    if user_row["lang"]:
        resp.set_cookie("lang", user_row["lang"], max_age=365 * 24 * 3600, secure=settings.cookie_secure, samesite="lax")
    return resp


# ── Sign in ──────────────────────────────────────────────────

@router.get("/login")
def login(request: Request, next: str = "/"):
    target = _safe_next(next)
    with db() as conn:
        if page_user(conn, request):
            return _redirect(target)
        if _dev_login():
            return render(request, "login_dev.html", next=target)
        if not throttle.allow(("login", client_ip(request)), settings.limit_login_per_10min, 600):
            return render(request, "error.html", status_code=429, message=_("Too many attempts. Please wait a few minutes."))
        try:
            pending = oidc.new_login()
            url = oidc.authorization_url(pending)
        except oidc.SignInError as exc:
            logger.error("Sign-in unavailable: %s", exc)
            return render(request, "error.html", status_code=503,
                          message=_("The station's sign-in can't be reached at the moment. Please try again later."))
        cookie = oidc.new_login()["state"]   # just a random value binding this sign-in to this browser
        conn.execute("DELETE FROM logins WHERE expires_at < ?", (now_iso(),))
        conn.execute("INSERT INTO logins (cookie_hash, state, nonce, verifier, next, expires_at) VALUES (?,?,?,?,?,?)",
                     (sha256_hex(cookie), pending["state"], pending["nonce"], pending["verifier"], target,
                      iso(utcnow() + timedelta(minutes=LOGIN_MINUTES))))
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(LOGIN_COOKIE, cookie, max_age=LOGIN_MINUTES * 60, httponly=True, secure=settings.cookie_secure,
                    samesite="lax", path="/")
    return resp


@router.post("/login/dev")
def login_dev(request: Request, email: str = Form(""), name: str = Form(""), admin: str = Form(""),
              next: str = Form("/"), csrf: str = Form("")):
    """Development only: sign in as anyone, as if the login service had said so."""
    check_csrf(request, csrf)
    if not _dev_login():
        return render(request, "error.html", status_code=404, message=_("This page doesn't exist."))
    email = email.strip().lower() or "dev@example.org"
    services = [settings.service] + ([settings.admin_service] if admin else [])
    with db() as conn:
        user = auth.upsert_user(conn, {"sub": f"dev:{email}", "email": email, "name": name or email.split("@")[0],
                                       "nx_services": services})
        return _signed_in(request, conn, user, None, _safe_next(next))


@router.get("/auth/callback")
def callback(request: Request, state: str = "", code: str = "", error: str = ""):
    cookie = request.cookies.get(LOGIN_COOKIE)
    with db() as conn:
        pending = conn.execute("SELECT * FROM logins WHERE cookie_hash = ? AND expires_at >= ?",
                               (sha256_hex(cookie or ""), now_iso())).fetchone() if cookie else None
        if pending is not None:
            conn.execute("DELETE FROM logins WHERE cookie_hash = ?", (pending["cookie_hash"],))
    # The transaction above has committed: a used sign-in can't be replayed, whatever happens next.
    if pending is None or not state or state != pending["state"]:
        return render(request, "error.html", status_code=400,
                      message=_("The sign-in took too long or was started in another browser. Please sign in again."))
    if error or not code:
        if error == "access_denied":
            return _redirect("/?done=sign_in_cancelled")
        logger.warning("Sign-in failed at the login service: %s", error or "no code")
        return render(request, "error.html", status_code=400, message=_("The sign-in didn't work. Please try again."))
    try:
        claims, id_token = oidc.exchange(code, dict(pending))
    except oidc.NoAccess:
        return render(request, "error.html", status_code=403, message=_(
            "Your NETWORK XXIII account doesn't have access to Secrets. Access is granted on request: {c}.",
            c=settings.contact_email))
    except oidc.SignInError as exc:
        logger.warning("Sign-in failed: %s", exc)
        return render(request, "error.html", status_code=400, message=_("The sign-in didn't work. Please try again."))
    with db() as conn:
        user = auth.upsert_user(conn, claims)
        return _signed_in(request, conn, user, id_token, _safe_next(pending["next"]))


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        id_token = auth.delete_session(conn, request.cookies.get(SESSION_COOKIE))
    target = (None if _dev_login() else oidc.logout_url(id_token)) or "/?done=signed_out"
    resp = _redirect(target)
    resp.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True)
    return resp


# ── Account page ─────────────────────────────────────────────

@router.get("/account")
def account(request: Request):
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return _redirect("/login?next=/account")
        sessions = conn.execute("SELECT browser, created_at, last_seen_at, id_hash FROM sessions WHERE user_id = ?"
                                " ORDER BY last_seen_at DESC", (user["user_id"],)).fetchall()
        shares = conn.execute("SELECT COUNT(*) FROM shares WHERE user_id = ?", (user["user_id"],)).fetchone()[0]
    return render(request, "account.html", user=user, nav="account", sessions=sessions, shares=shares,
                  current_session=sha256_hex(request.cookies.get(SESSION_COOKIE) or ""))


@router.post("/account/sessions/end-others")
def end_other_sessions(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return _redirect("/login")
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND id_hash != ?",
                     (user["user_id"], sha256_hex(request.cookies.get(SESSION_COOKIE) or "")))
    return _redirect("/account?done=sessions_ended")


@router.post("/account/delete")
def account_delete(request: Request, confirm: str = Form(""), csrf: str = Form("")):
    """Deletes everything Secrets holds about the account. The account at the login service stays."""
    check_csrf(request, csrf)
    with db() as conn:
        user = page_user(conn, request)
        if user is None:
            return _redirect("/login")
        if confirm != "yes":
            return _redirect("/account")
        _audit(conn, None, "account_deleted", user["email"])
        conn.execute("DELETE FROM users WHERE id = ?", (user["user_id"],))   # cascades to sessions, shares, links, events
    resp = _redirect("/?done=deleted")
    resp.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True)
    return resp
