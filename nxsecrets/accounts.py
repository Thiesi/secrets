"""
Sign-in through the station's login service, sign-out, and the account page.

There are no local passwords: the login service establishes who someone is (including two-step sign-in),
and its service grant decides who may use the app. The app keeps the subject, address and name it was given,
the language, and its own sessions.

Silent sign-in check: while someone is signed in at the login service, it sets the hint cookie nx_sso_hint on
.networkxxiii.de. A page visit by someone who isn't signed in here, with that hint, is sent once per browser
session to the login service with prompt=none: it either signs them in without asking, or comes straight back,
and the visitor stays anonymous without a message. Never on secret links, the API, assets or sign-in paths.
"""
import logging
from datetime import timedelta

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware

from . import auth, oidc, throttle
from .config import settings
from .db import db
from .i18n import _
from .pages import not_found, page_user, render
from .util import iso, now_iso, sha256_hex, utcnow
from .web import SESSION_COOKIE, browser_family, check_csrf, client_ip

logger = logging.getLogger("nxsecrets.accounts")
router = APIRouter()

LOGIN_COOKIE = ("__Host-" if settings.cookie_secure else "") + "secrets_login"
LOGIN_MINUTES = 15
SSO_HINT_COOKIE = "nx_sso_hint"     # set by login.networkxxiii.de; no identity, may be stale
SSO_TRIED_COOKIE = ("__Host-" if settings.cookie_secure else "") + "secrets_sso_tried"   # browser-session cookie
# Paths a silent check never runs on: one-time secret links, the API, assets, and the sign-in itself.
SILENT_SKIP = ("/s", "/api", "/static", "/auth", "/login", "/logout", "/lang", "/healthz", "/robots.txt", "/favicon.ico")
# Answers to prompt=none that just mean "not now": back to the page without a message, and without a log line.
SILENT_QUIET_ERRORS = {"login_required", "interaction_required", "consent_required", "access_denied"}
# logins.silent: 0 an explicit sign-in; 1 a silent check (prompt=none); 2 its one retry without prompt=none.
# Hydra answers prompt=none with consent_required until consent is remembered for this client, but only after
# the login, the session and the grant check have passed. The retry then completes without any page (the login
# is reused, consent is implied), and the login service remembers the consent for later silent checks.
EXPLICIT, SILENT, SILENT_RETRY = 0, 1, 2


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _safe_next(target: str | None) -> str:
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


def _mark_tried(resp) -> None:
    """No silent sign-in check for the rest of this browser session (no Max-Age: gone when the browser closes)."""
    resp.set_cookie(SSO_TRIED_COOKIE, "1", httponly=True, secure=settings.cookie_secure, samesite="lax", path="/")


def _set_session(resp, sid: str) -> None:
    resp.set_cookie(SESSION_COOKIE, sid, max_age=settings.session_max_days * 24 * 3600, httponly=True,
                    secure=settings.cookie_secure, samesite="lax", path="/")


def _audit(conn, actor_id, action, target=None, detail=None):
    conn.execute("INSERT INTO audit (at, actor_id, action, target, detail) VALUES (?,?,?,?,?)",
                 (now_iso(), actor_id, action, target, detail))


def _dev_login() -> bool:
    """Development without the login service: a local form stands in for it."""
    return settings.dev_mode and not settings.oidc_client_secret


def _signed_in(request: Request, conn, user_row, id_token: str | None, target: str, silent: bool = False):
    if user_row["disabled_at"]:
        if silent:
            return _quietly_back(target)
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


def _start_login(conn, target: str, mode: int = EXPLICIT) -> RedirectResponse:
    """Store a pending sign-in, bind it to this browser, and send the browser to the login service.
    Raises oidc.SignInError if the login service can't be reached."""
    pending = oidc.new_login()
    url = oidc.authorization_url(pending, silent=mode == SILENT)
    cookie = oidc.new_login()["state"]   # just a random value binding this sign-in to this browser
    conn.execute("DELETE FROM logins WHERE expires_at < ?", (now_iso(),))
    conn.execute("INSERT INTO logins (cookie_hash, state, nonce, verifier, next, expires_at, silent) VALUES (?,?,?,?,?,?,?)",
                 (sha256_hex(cookie), pending["state"], pending["nonce"], pending["verifier"], target,
                  iso(utcnow() + timedelta(minutes=LOGIN_MINUTES)), mode))
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(LOGIN_COOKIE, cookie, max_age=LOGIN_MINUTES * 60, httponly=True, secure=settings.cookie_secure,
                    samesite="lax", path="/")
    return resp


def _quietly_back(target: str) -> RedirectResponse:
    """A silent check that didn't sign anyone in: back to the page, anonymous, no message."""
    resp = _redirect(target)
    resp.delete_cookie(LOGIN_COOKIE, path="/", secure=settings.cookie_secure, httponly=True)
    _mark_tried(resp)
    return resp


def _wants_silent_check(request: Request) -> bool:
    """Cheap checks first: no database access unless the hint cookie is there."""
    if request.method != "GET" or _dev_login():
        return False
    if not request.cookies.get(SSO_HINT_COOKIE) or request.cookies.get(SSO_TRIED_COOKIE):
        return False
    path = request.url.path
    if any(path == p or path.startswith(p + "/") for p in SILENT_SKIP):
        return False
    h = request.headers   # a page the browser navigates to, not a prefetch, a frame or a script's request
    if h.get("sec-fetch-dest", "document") != "document" or h.get("sec-fetch-mode", "navigate") != "navigate":
        return False
    return "prefetch" not in (h.get("sec-purpose", "") + h.get("purpose", "")).lower()


def silent_check(request: Request) -> tuple[RedirectResponse | None, bool]:
    """(redirect, mark): the redirect for a silent sign-in check, or None to serve the page as usual; and whether
    the page should set the "tried" cookie. The cookie also goes on the redirect itself, so nothing can loop."""
    if not _wants_silent_check(request):
        return None, False
    target = _safe_next(request.url.path + (f"?{request.url.query}" if request.url.query else ""))
    with db() as conn:
        if page_user(conn, request):
            return None, False
        try:
            resp = _start_login(conn, target, SILENT)
        except oidc.SignInError as exc:
            logger.warning("Silent sign-in check skipped, login service unreachable: %s", exc)
            return None, True   # don't wait for an unreachable login service on every page
    _mark_tried(resp)
    return resp, True


class SilentSignIn(BaseHTTPMiddleware):
    """Runs the silent sign-in check before the page (see the module docstring)."""

    async def dispatch(self, request: Request, call_next):
        redirect, mark = await run_in_threadpool(silent_check, request)
        if redirect is not None:
            return redirect
        response = await call_next(request)
        if mark:
            _mark_tried(response)
        return response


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
            return _start_login(conn, target)
        except oidc.SignInError as exc:
            logger.error("Sign-in unavailable: %s", exc)
            return render(request, "error.html", status_code=503,
                          message=_("The station's sign-in can't be reached at the moment. Please try again later."))


@router.post("/login/dev")
def login_dev(request: Request, email: str = Form(""), name: str = Form(""), admin: str = Form(""),
              next: str = Form("/"), csrf: str = Form("")):
    """Development only: sign in as anyone, as if the login service had said so."""
    check_csrf(request, csrf)
    if not _dev_login():
        return not_found(request)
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
    silent = pending["silent"] in (SILENT, SILENT_RETRY)
    target = _safe_next(pending["next"])
    if pending["silent"] == SILENT and error == "consent_required":
        # Signed in at the station, only the consent isn't remembered yet: ask once more without prompt=none.
        try:
            with db() as conn:
                resp = _start_login(conn, target, SILENT_RETRY)
        except oidc.SignInError as exc:
            logger.warning("Silent sign-in retry skipped, login service unreachable: %s", exc)
            return _quietly_back(target)
        _mark_tried(resp)
        return resp
    if silent and (error or not code):
        if error not in SILENT_QUIET_ERRORS:
            logger.warning("Silent sign-in check failed at the login service: %s", error or "no code")
        return _quietly_back(target)
    if error or not code:
        if error == "access_denied":
            resp = _redirect("/?done=sign_in_cancelled")
            _mark_tried(resp)   # just said no at the login service: don't ask it again silently
            return resp
        logger.warning("Sign-in failed at the login service: %s", error or "no code")
        return render(request, "error.html", status_code=400, message=_("The sign-in didn't work. Please try again."))
    try:
        claims, id_token = oidc.exchange(code, dict(pending))
    except oidc.NoAccess:
        if silent:   # signed in at the station, but without the Secrets grant: they never asked to sign in here
            return _quietly_back(target)
        return render(request, "error.html", status_code=403, message=_(
            "Your NETWORK XXIII account doesn't have access to Secrets. Access is granted on request: {c}.",
            c=settings.contact_email))
    except oidc.SignInError as exc:
        logger.warning("%s failed: %s", "Silent sign-in check" if silent else "Sign-in", exc)
        if silent:
            return _quietly_back(target)
        return render(request, "error.html", status_code=400, message=_("The sign-in didn't work. Please try again."))
    with db() as conn:
        user = auth.upsert_user(conn, claims)
        return _signed_in(request, conn, user, id_token, target, silent=silent)


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        id_token = auth.delete_session(conn, request.cookies.get(SESSION_COOKIE))
    target = (None if _dev_login() else oidc.logout_url(id_token)) or "/?done=signed_out"
    resp = _redirect(target)
    resp.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True)
    _mark_tried(resp)   # signed out on purpose: no silent sign-in again in this browser session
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
        devices = conn.execute("SELECT id, browser, created_at, last_seen_at FROM devices WHERE user_id = ?"
                               " ORDER BY last_seen_at DESC, created_at DESC", (user["user_id"],)).fetchall()
    return render(request, "account.html", user=user, nav="account", sessions=sessions, shares=shares, devices=devices,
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
    _mark_tried(resp)   # a silent sign-in would create the account again right away
    return resp
