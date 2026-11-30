"""HTML pages that don't need an account: generator, reveal page, how it works, language, health."""
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse, RedirectResponse

from . import __version__, i18n
from .auth import current_user
from .config import settings
from .db import connect, db
from .i18n import _
from .web import templates

router = APIRouter()

# Short notices after a redirect (?done=<code>): only fixed texts, nothing from the URL is shown.
DONE = {
    "registered": ("ok", "Almost done: we sent you an e-mail. Click the link in it to activate your account."),
    "verified": ("ok", "Your address is confirmed and your account is active."),
    "signed_out": ("info", "You have been signed out."),
    "reset_sent": ("info", "If an account exists for this address, we've sent a link to set a new password."),
    "password_set": ("ok", "Your new password is set. Please sign in."),
    "password_changed": ("ok", "Your password has been changed."),
    "totp_on": ("ok", "Two-factor sign-in is on."),
    "totp_off": ("info", "Two-factor sign-in is off."),
    "sessions_ended": ("ok", "All other sessions have been signed out."),
    "reconfirmed": ("ok", "Thanks! Your account is confirmed for another year."),
    "revoked": ("ok", "The link has been revoked and the secret deleted."),
    "extended": ("ok", "The validity has been extended."),
    "name_changed": ("ok", "Your name has been saved."),
    "deleted": ("info", "Your account has been deleted."),
    "verify_sent": ("info", "If the account exists and isn't confirmed yet, we've sent a new confirmation link."),
}


def _static_version() -> str:
    """Short hash over all CSS/JS, used as ?v= so an update reaches browsers at once."""
    import hashlib

    h = hashlib.sha256()
    for path in sorted((Path(__file__).parent / "static").rglob("*")):
        if path.suffix in (".css", ".js") and path.is_file():
            h.update(path.read_bytes())
    return h.hexdigest()[:10]


STATIC_VERSION = _static_version()


def page_user(conn, request: Request):
    user = current_user(conn, request)
    if user is None:
        return None
    u = dict(user)
    u["initials"] = "".join(w[0] for w in (u["name"] or "?").split()[:2]).upper()
    return u


def render(request: Request, name: str, *, user=None, status_code: int = 200, **ctx):
    lang = getattr(request.state, "lang", "en")
    flashes = []
    done = request.query_params.get("done")
    if done in DONE:
        kind, text = DONE[done]
        flashes.append((kind, _(text)))
    context = {
        "user": user, "lang": lang, "csrf": getattr(request.state, "csrf", ""), "settings": settings,
        "version": STATIC_VERSION, "app_version": __version__, "flashes": flashes, "js_strings": i18n.catalog(lang), **ctx,
    }
    return templates.TemplateResponse(request, name, context, status_code=status_code)


def generator_groups():
    return [
        (_("Passwords"), [("password", _("Password"), "16"), ("initial", _("Initial account password"), "AD"),
                          ("passphrase", _("Passphrase"), _("words")), ("pin", _("PIN"), "0–9"), ("wifi", _("Wi-Fi (WPA2/3)"), "20")]),
        (_("Keys & tokens"), [("apikey", _("API key / token"), ""), ("hex", _("Hex key"), "256 bit"), ("b64", _("Base64 key"), ""),
                              ("uuid", _("UUID v4"), ""), ("jwt", _("JWT / HMAC secret"), "")]),
        (_("Frameworks"), [("django", _("Django SECRET_KEY"), ""), ("laravel", _("Laravel APP_KEY"), ""), ("wordpress", _("WordPress salts"), "")]),
        (_("Recovery & 2FA"), [("backup", _("Backup codes"), ""), ("totp", _("TOTP seed"), "base32")]),
        (_("Your own"), [("own", _("Text or note to share"), "")]),
    ]


@router.get("/")
def index(request: Request):
    with db() as conn:
        user = page_user(conn, request)
    return render(request, "index.html", user=user, nav="generate", generator_groups=generator_groups())


@router.get("/s/{link_id}")
def reveal_page(request: Request, link_id: str):
    # Deliberately no database access: a GET (e.g. by a mail scanner) must not touch the secret.
    return render(request, "reveal.html")


@router.get("/how")
def how(request: Request):
    with db() as conn:
        user = page_user(conn, request)
    lang = getattr(request.state, "lang", "en")
    name = f"how.{lang}.html" if (Path(__file__).parent / "templates" / f"how.{lang}.html").exists() else "how.en.html"
    return render(request, name, user=user, nav="how")


@router.get("/lang/{code}")
def set_lang(code: str, next: str = "/"):
    if code not in i18n.LANGS:
        code = "en"
    if not next.startswith("/") or next.startswith("//") or "\\" in next:
        next = "/"
    resp = RedirectResponse(next, status_code=303)
    resp.set_cookie("lang", code, max_age=365 * 24 * 3600, secure=settings.cookie_secure, samesite="lax", path="/")
    return resp


@router.get("/healthz")
def healthz():
    conn = connect()
    try:
        conn.execute("SELECT 1").fetchone()
    finally:
        conn.close()
    return PlainTextResponse("ok")
