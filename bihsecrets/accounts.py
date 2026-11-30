"""
Accounts: register (allowed domains only; the account works only after the
address is confirmed), sign in (+ optional TOTP), password reset, account page,
yearly re-confirmation.

Answers never reveal whether an address has an account.
"""
import logging
from datetime import timedelta

import segno
from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, notify, throttle
from .config import settings
from .db import db
from .i18n import _
from .pages import page_user, render
from .util import iso, now_iso, parse_iso, utcnow
from .web import SESSION_COOKIE, browser_family, check_csrf, client_ip

logger = logging.getLogger("bihsecrets.accounts")
router = APIRouter()

MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def _safe_next(target: str | None) -> str:
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


def _set_session(resp, sid: str, stage: str) -> None:
    max_age = 600 if stage == "totp" else settings.session_max_days * 24 * 3600
    resp.set_cookie(SESSION_COOKIE, sid, max_age=max_age, httponly=True, secure=settings.cookie_secure,
                    samesite="lax", path="/")


def _audit(conn, actor_id, action, target=None, detail=None):
    conn.execute("INSERT INTO audit (at, actor_id, action, target, detail) VALUES (?,?,?,?,?)",
                 (now_iso(), actor_id, action, target, detail))


def _password_problem(password: str, email: str) -> str | None:
    if len(password) < settings.min_password_length:
        return _("The password must be at least {n} characters long.", n=settings.min_password_length)
    if len(password) > 512:
        return _("The password is too long.")
    local = email.split("@")[0].lower()
    if password.lower() in email.lower() or (len(local) >= 4 and local in password.lower()):
        return _("The password must not contain your e-mail address.")
    return None


def _mail_form_allowed(request: Request) -> bool:
    return throttle.allow(("mailform", client_ip(request)), settings.limit_mail_forms_per_hour, 3600)


# ── Register ─────────────────────────────────────────────────

@router.get("/register")
def register_form(request: Request):
    with db() as conn:
        if page_user(conn, request):
            return _redirect("/")
    return render(request, "register.html", domains=settings.domains)


@router.post("/register")
def register(request: Request, email: str = Form(""), name: str = Form(""), password: str = Form(""),
             csrf: str = Form("")):
    check_csrf(request, csrf)
    email, name = auth.normalize_email(email), " ".join(name.split())[:100]
    errors = {}
    if not auth.domain_allowed(email):
        errors["email"] = _("Please use your BIH, Charité, CFM or DHZC address. Other addresses can't be registered.")
    if not name:
        errors["name"] = _("Please enter your name. Recipients see it as the sender.")
    problem = _password_problem(password, email)
    if problem:
        errors["password"] = problem
    if errors:
        return render(request, "register.html", status_code=400, domains=settings.domains, errors=errors,
                      form={"email": email, "name": name})
    if not _mail_form_allowed(request):
        return render(request, "register.html", status_code=429, domains=settings.domains, form={"email": email, "name": name},
                      errors={"form": _("Too many attempts. Please wait a while and try again.")})
    lang = request.state.lang
    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user is None:
            cur = conn.execute(
                "INSERT INTO users (email, name, password_hash, lang, created_at) VALUES (?,?,?,?,?)",
                (email, name, auth.hash_password(password), lang, now_iso()),
            )
            token = auth.issue_token(conn, cur.lastrowid, "verify", 24)
            notify.verify_address(email, name, token, lang)
            _audit(conn, cur.lastrowid, "register", email)
        elif not user["verified_at"]:
            # Registered before but never confirmed: take the new details, send a fresh link.
            conn.execute("UPDATE users SET name = ?, password_hash = ?, lang = ? WHERE id = ?",
                         (name, auth.hash_password(password), lang, user["id"]))
            notify.verify_address(email, name, auth.issue_token(conn, user["id"], "verify", 24), lang)
        else:
            # Already has an account: say so by mail only (the page looks the same either way).
            token = auth.issue_token(conn, user["id"], "reset", 1)
            notify.reset_password(email, user["name"], token, user["lang"] or lang)
    return _redirect("/login?done=registered")


@router.get("/verify/{token}")
def verify(request: Request, token: str):
    with db() as conn:
        row = auth.use_token(conn, token, "verify")
        if row is None:
            return render(request, "error.html", status_code=400,
                          message=_("This confirmation link is invalid or has expired. Sign in to get a new one."))
        conn.execute("UPDATE users SET verified_at = COALESCE(verified_at, ?), confirmed_until = ?, last_login_at = ? WHERE id = ?",
                     (now_iso(), iso(utcnow() + timedelta(days=settings.reconfirm_days)), now_iso(), row["user_id"]))
        _audit(conn, row["user_id"], "verified")
        user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        if user["disabled_at"]:
            return _redirect("/login")
        sid = auth.create_session(conn, user["id"], "full", browser_family(request.headers.get("user-agent")))
    resp = _redirect("/?done=verified")
    _set_session(resp, sid, "full")
    return resp


@router.post("/verify/resend")
def verify_resend(request: Request, email: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    email = auth.normalize_email(email)
    if _mail_form_allowed(request):
        with db() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ? AND verified_at IS NULL", (email,)).fetchone()
            if user is not None:
                notify.verify_address(email, user["name"], auth.issue_token(conn, user["id"], "verify", 24),
                                      user["lang"] or request.state.lang)
    return _redirect("/login?done=verify_sent")


# ── Sign in ──────────────────────────────────────────────────

@router.get("/login")
def login_form(request: Request, next: str = "/"):
    with db() as conn:
        if page_user(conn, request):
            return _redirect(_safe_next(next))
    return render(request, "login.html", next=_safe_next(next))


@router.post("/login")
def login(request: Request, email: str = Form(""), password: str = Form(""), next: str = Form("/"),
          csrf: str = Form("")):
    check_csrf(request, csrf)
    email, target = auth.normalize_email(email), _safe_next(next)

    def fail(message: str, status: int = 400, **extra):
        return render(request, "login.html", status_code=status, next=target, form={"email": email},
                      errors={"form": message}, **extra)

    if not throttle.allow(("login", client_ip(request)), settings.limit_login_per_10min, 600):
        return fail(_("Too many attempts. Please wait a few minutes."), 429)
    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and user["locked_until"] and parse_iso(user["locked_until"]) > utcnow():
            return fail(_("Too many wrong passwords. This account is locked for {n} minutes; or set a new password.", n=LOCK_MINUTES), 429)
        if not auth.verify_password(user["password_hash"] if user else None, password):
            if user:
                failures = user["failed_logins"] + 1
                locked = iso(utcnow() + timedelta(minutes=LOCK_MINUTES)) if failures >= MAX_FAILED_LOGINS else None
                conn.execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                             (0 if locked else failures, locked, user["id"]))
            return fail(_("E-mail address or password is wrong."))
        if user["disabled_at"]:
            return fail(_("This account is disabled. Please contact {c}.", c=settings.contact_email), 403)
        if not user["verified_at"]:
            return fail(_("Please confirm your address first: click the link in the e-mail we sent you."), 403, unverified=True)
        conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],))
        stage = "totp" if user["totp_enabled"] else "full"
        if stage == "full":
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso(), user["id"]))
        sid = auth.create_session(conn, user["id"], stage, browser_family(request.headers.get("user-agent")))
    resp = _redirect(f"/login/totp?next={target}" if stage == "totp" else target)
    _set_session(resp, sid, stage)
    if user["lang"]:
        resp.set_cookie("lang", user["lang"], max_age=365 * 24 * 3600, secure=settings.cookie_secure, samesite="lax")
    return resp


@router.get("/login/totp")
def totp_form(request: Request, next: str = "/"):
    with db() as conn:
        session = auth.load_session(conn, request.cookies.get(SESSION_COOKIE))
    if session is None or session["stage"] != "totp":
        return _redirect("/login")
    return render(request, "totp.html", next=_safe_next(next))


@router.post("/login/totp")
def totp_submit(request: Request, code: str = Form(""), next: str = Form("/"), csrf: str = Form("")):
    check_csrf(request, csrf)
    target = _safe_next(next)
    if not throttle.allow(("login", client_ip(request)), settings.limit_login_per_10min, 600):
        return render(request, "totp.html", status_code=429, next=target, errors={"form": _("Too many attempts. Please wait a few minutes.")})
    with db() as conn:
        old_sid = request.cookies.get(SESSION_COOKIE)
        session = auth.load_session(conn, old_sid)
        if session is None or session["stage"] != "totp":
            return _redirect("/login")
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        step = auth.totp_check(user["totp_secret"], code, user["totp_last_step"])
        if step is None:
            return render(request, "totp.html", status_code=400, next=target, errors={"form": _("The code is wrong or has expired. Please try the current code.")})
        conn.execute("UPDATE users SET totp_last_step = ?, last_login_at = ? WHERE id = ?", (step, now_iso(), user["id"]))
        auth.delete_session(conn, old_sid)       # new session id after the second factor
        sid = auth.create_session(conn, user["id"], "full", browser_family(request.headers.get("user-agent")))
    resp = _redirect(target)
    _set_session(resp, sid, "full")
    return resp


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        auth.delete_session(conn, request.cookies.get(SESSION_COOKIE))
    resp = _redirect("/?done=signed_out")
    resp.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True)
    return resp


# ── Forgotten password ───────────────────────────────────────

@router.get("/forgot")
def forgot_form(request: Request):
    return render(request, "forgot.html")


@router.post("/forgot")
def forgot(request: Request, email: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    email = auth.normalize_email(email)
    if _mail_form_allowed(request):
        with db() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ? AND verified_at IS NOT NULL AND disabled_at IS NULL",
                                (email,)).fetchone()
            if user is not None:
                notify.reset_password(email, user["name"], auth.issue_token(conn, user["id"], "reset", 1),
                                      user["lang"] or request.state.lang)
    return _redirect("/login?done=reset_sent")


@router.get("/reset/{token}")
def reset_form(request: Request, token: str):
    with db() as conn:
        if auth.use_token(conn, token, "reset", consume=False) is None:
            return render(request, "error.html", status_code=400, message=_("This link is invalid or has expired. Please request a new one."))
    return render(request, "reset.html", token=token)


@router.post("/reset/{token}")
def reset(request: Request, token: str, password: str = Form(""), password2: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        row = auth.use_token(conn, token, "reset", consume=False)
        if row is None:
            return render(request, "error.html", status_code=400, message=_("This link is invalid or has expired. Please request a new one."))
        user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        problem = _password_problem(password, user["email"]) or (None if password == password2 else _("The two passwords don't match."))
        if problem:
            return render(request, "reset.html", status_code=400, token=token, errors={"password": problem})
        auth.use_token(conn, token, "reset")
        conn.execute("UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = NULL, verified_at = COALESCE(verified_at, ?) WHERE id = ?",
                     (auth.hash_password(password), now_iso(), user["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        _audit(conn, user["id"], "password_reset")
    return _redirect("/login?done=password_set")


# ── Account page ─────────────────────────────────────────────

def _account(request: Request, conn, **ctx):
    user = page_user(conn, request)
    if user is None:
        return None
    full = conn.execute("SELECT * FROM users WHERE id = ?", (user["user_id"],)).fetchone()
    sessions = conn.execute("SELECT browser, created_at, last_seen_at, id_hash FROM sessions WHERE user_id = ? AND stage = 'full' ORDER BY last_seen_at DESC",
                            (user["user_id"],)).fetchall()
    qr = None
    if full["totp_secret"] and not full["totp_enabled"]:
        qr = segno.make(auth.totp_uri(full["totp_secret"], full["email"]), error="m").svg_data_uri(scale=5, border=2, dark="#003754")
    return render(request, "account.html", user=user, nav="account", account=full, sessions=sessions, totp_qr=qr,
                  current_session=auth.sha256_hex(request.cookies.get(SESSION_COOKIE) or ""), **ctx)


@router.get("/account")
def account(request: Request):
    with db() as conn:
        page = _account(request, conn)
    return page or _redirect("/login?next=/account")


def _signed_in(conn, request):
    return page_user(conn, request)


@router.post("/account/name")
def account_name(request: Request, name: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = _signed_in(conn, request)
        if user is None:
            return _redirect("/login")
        name = " ".join(name.split())[:100]
        if not name:
            return _account(request, conn, errors={"name": _("Please enter your name.")})
        conn.execute("UPDATE users SET name = ? WHERE id = ?", (name, user["user_id"]))
    return _redirect("/account?done=name_changed")


@router.post("/account/password")
def account_password(request: Request, current: str = Form(""), password: str = Form(""), password2: str = Form(""),
                     csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = _signed_in(conn, request)
        if user is None:
            return _redirect("/login")
        full = conn.execute("SELECT * FROM users WHERE id = ?", (user["user_id"],)).fetchone()
        if not auth.verify_password(full["password_hash"], current):
            return _account(request, conn, errors={"password": _("Your current password is wrong.")})
        problem = _password_problem(password, full["email"]) or (None if password == password2 else _("The two passwords don't match."))
        if problem:
            return _account(request, conn, errors={"password": problem})
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (auth.hash_password(password), full["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND id_hash != ?",
                     (full["id"], auth.sha256_hex(request.cookies.get(SESSION_COOKIE) or "")))
        _audit(conn, full["id"], "password_changed")
    return _redirect("/account?done=password_changed")


@router.post("/account/totp/start")
def totp_start(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = _signed_in(conn, request)
        if user is None:
            return _redirect("/login")
        conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ? AND totp_enabled = 0",
                     (auth.new_totp_secret(), user["user_id"]))
    return _redirect("/account#totp")


@router.post("/account/totp/enable")
def totp_enable(request: Request, code: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = _signed_in(conn, request)
        if user is None:
            return _redirect("/login")
        full = conn.execute("SELECT * FROM users WHERE id = ?", (user["user_id"],)).fetchone()
        step = auth.totp_check(full["totp_secret"], code, None) if full["totp_secret"] else None
        if step is None:
            return _account(request, conn, errors={"totp": _("The code is wrong. Check the time on your phone and try the current code.")})
        conn.execute("UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?", (step, full["id"]))
        _audit(conn, full["id"], "totp_enabled")
    return _redirect("/account?done=totp_on")


@router.post("/account/totp/disable")
def totp_disable(request: Request, current: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = _signed_in(conn, request)
        if user is None:
            return _redirect("/login")
        full = conn.execute("SELECT * FROM users WHERE id = ?", (user["user_id"],)).fetchone()
        if not auth.verify_password(full["password_hash"], current):
            return _account(request, conn, errors={"totp_off": _("Your password is wrong.")})
        conn.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = NULL WHERE id = ?", (full["id"],))
        _audit(conn, full["id"], "totp_disabled")
    return _redirect("/account?done=totp_off")


@router.post("/account/sessions/end-others")
def end_other_sessions(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = _signed_in(conn, request)
        if user is None:
            return _redirect("/login")
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND id_hash != ?",
                     (user["user_id"], auth.sha256_hex(request.cookies.get(SESSION_COOKIE) or "")))
    return _redirect("/account?done=sessions_ended")


@router.post("/account/delete")
def account_delete(request: Request, current: str = Form(""), csrf: str = Form("")):
    check_csrf(request, csrf)
    with db() as conn:
        user = _signed_in(conn, request)
        if user is None:
            return _redirect("/login")
        full = conn.execute("SELECT * FROM users WHERE id = ?", (user["user_id"],)).fetchone()
        if not auth.verify_password(full["password_hash"], current):
            return _account(request, conn, errors={"delete": _("Your password is wrong.")})
        _audit(conn, full["id"], "account_deleted", full["email"])
        conn.execute("DELETE FROM users WHERE id = ?", (full["id"],))   # cascades to sessions, shares, links, events
    resp = _redirect("/?done=deleted")
    resp.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True)
    return resp


@router.get("/reconfirm/{token}")
def reconfirm(request: Request, token: str):
    with db() as conn:
        row = auth.use_token(conn, token, "reconfirm")
        if row is None:
            return render(request, "error.html", status_code=400, message=_("This link is invalid or has expired."))
        conn.execute("UPDATE users SET confirmed_until = ?, reconfirm_sent_at = NULL WHERE id = ?",
                     (iso(utcnow() + timedelta(days=settings.reconfirm_days)), row["user_id"]))
        _audit(conn, row["user_id"], "reconfirmed")
    return _redirect("/?done=reconfirmed")
