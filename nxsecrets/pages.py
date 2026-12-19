"""HTML pages that don't need an account: generator, reveal page, how it works, language, health."""
import random
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse, RedirectResponse

from . import __version__, i18n
from .auth import current_user
from .config import settings
from .db import connect, db
from .i18n import _
from .util import sha256_hex
from .web import templates

router = APIRouter()

# Short notices after a redirect (?done=<code>): only fixed texts, nothing from the URL is shown.
DONE = {
    "signed_out": ("info", "You have been signed out."),
    "sign_in_cancelled": ("info", "The sign-in was cancelled."),
    "sessions_ended": ("ok", "All other sessions have been signed out."),
    "revoked": ("ok", "The link has been revoked and the secret deleted."),
    "extended": ("ok", "The validity has been extended."),
    "device_removed": ("ok", "The browser has been removed and signed out of Secrets."),
    "deleted": ("info", "Everything Secrets stored about your account has been deleted."),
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


def page_user(conn, request: Request, touch: bool = True):
    user = current_user(conn, request, touch)
    if user is None:
        return None
    u = dict(user)
    u["key_slot"] = sha256_hex("secrets/key-slot/" + u["sub"])[:32]   # names this account's key in the browser's storage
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


# The station's 404 (NETWORKXXIII.de): a Farscape curse and a Kosh quote, picked per request. Kosh stays in English.
CURSES = ("Frell.", "Dren.", "Yotz.", "Hezmana.")
KOSH = ("The avalanche has already started. It is too late for the pebbles to vote.",
        "Understanding is a three-edged sword.", "And so it begins.", "You have always been here.",
        "If you go to Z'ha'dum, you will die.")


def _user_if_any(request: Request):
    """The signed-in user for error pages, so the header shows the account instead of "Sign in". An error page
    must still render when the database is the problem, so any failure here just means "nobody"."""
    try:
        with db() as conn:
            return page_user(conn, request)
    except Exception:  # noqa: BLE001
        return None


def not_found(request: Request):
    """For addresses that don't exist at all. Secret links never get here: /s/<id> always renders the
    reveal page, and the API answers in JSON."""
    return render(request, "notfound.html", user=_user_if_any(request), status_code=404,
                  curse=random.choice(CURSES), kosh=random.choice(KOSH))  # noqa: S311


def error_page(request: Request, status_code: int, message: str):
    return render(request, "error.html", user=_user_if_any(request), status_code=status_code, message=message)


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
def set_lang(request: Request, code: str, next: str = "/"):
    if code not in i18n.LANGS:
        code = "en"
    if not next.startswith("/") or next.startswith("//") or "\\" in next:
        next = "/"
    with db() as conn:
        user = current_user(conn, request)
        if user is not None:   # notifications by mail follow the language chosen here
            conn.execute("UPDATE users SET lang = ? WHERE id = ?", (code, user["user_id"]))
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
