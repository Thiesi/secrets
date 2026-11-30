"""
Request plumbing shared by all routes: the gateway check, security headers,
CSRF, client IP, language, templates.
"""
import ipaddress
import logging
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse, Response

from . import i18n
from .config import settings

logger = logging.getLogger("bihsecrets.web")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["_"] = i18n.gettext


def _localtime(value: str | None, fmt: str = "datetime") -> str:
    """ISO UTC from the database -> Berlin time, in the visitor's language."""
    if not value:
        return ""
    from zoneinfo import ZoneInfo

    from .util import parse_iso

    dt = parse_iso(value).astimezone(ZoneInfo("Europe/Berlin"))
    de = i18n.current.get() == "de"
    if fmt == "date":
        return dt.strftime("%d.%m.%Y" if de else "%d %b %Y")
    if fmt == "short":
        return dt.strftime("%d.%m., %H:%M" if de else "%d %b, %H:%M")
    return dt.strftime("%d.%m.%Y, %H:%M" if de else "%d %b %Y, %H:%M")


templates.env.filters["localtime"] = _localtime

CSRF_COOKIE = ("__Host-" if settings.cookie_secure else "") + "secrets_csrf"
SESSION_COOKIE = ("__Host-" if settings.cookie_secure else "") + "secrets_session"

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    # same-origin, not no-referrer: with no-referrer, browsers send "Origin: null" on form posts. External sites
    # still get no referrer, and the #key is never part of a Referer anyway.
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Strict-Transport-Security": "max-age=63072000",
}


def _is_local(host: str | None) -> bool:
    """Loopback address or unix socket (no address)."""
    if not host:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _forwarded(request: Request) -> list[str]:
    return [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]


def came_via_gateway(request: Request) -> bool:
    peer = request.client.host if request.client else None
    if settings.behind_local_proxy:
        # web01: b-gw -> local Apache -> unix socket (0660, only Apache can connect). web01's Apache sets
        # X-Secrets-Peer to the real TCP peer (%{CONN_REMOTE_ADDR}, which mod_remoteip doesn't rewrite) and
        # overwrites anything a client sent. Anyone reaching web01 directly shows up with their own address.
        return _is_local(peer) and request.headers.get(settings.peer_header, "").strip() in settings.proxies
    return peer in settings.proxies


class GatewayOnly(BaseHTTPMiddleware):
    """
    Only requests that came through b-gw are served; b-gw enforces the network rules for /api/anon/.
    Local requests without a forwarding chain are allowed for /healthz only, so a misconfigured proxy
    fails closed instead of opening a way around b-gw.
    Note: run uvicorn with --no-proxy-headers; this check reads the raw peer and header itself.
    """

    async def dispatch(self, request: Request, call_next):
        if not settings.dev_mode and not came_via_gateway(request):
            peer = request.client.host if request.client else "unix socket"
            local_health = request.url.path == "/healthz" and _is_local(request.client.host if request.client else None)
            if not local_health:
                logger.warning("Refused request not routed via the gateway (peer %s, path %s)", peer, request.url.path)
                return PlainTextResponse("Forbidden", status_code=403)
        return await call_next(request)


class Headers(BaseHTTPMiddleware):
    """Security headers, no caching, language, and a CSRF cookie for every visitor."""

    async def dispatch(self, request: Request, call_next):
        lang = i18n.pick(request.cookies.get("lang"), request.headers.get("accept-language"))
        token = i18n.current.set(lang)
        request.state.lang = lang
        csrf = request.cookies.get(CSRF_COOKIE)
        new_csrf = None
        if not csrf or not re.fullmatch(r"[A-Za-z0-9_-]{43}", csrf):
            csrf = new_csrf = secrets.token_urlsafe(32)
        request.state.csrf = csrf
        try:
            response: Response = await call_next(request)
        finally:
            i18n.current.reset(token)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.path.startswith("/static/"):
            # Revalidate every time (cheap 304 via ETag/Last-Modified): ES modules import each other without a
            # version parameter, so a long max-age would keep old scripts after an update.
            response.headers["Cache-Control"] = "no-cache"
        else:
            response.headers["Cache-Control"] = "no-store"
        if new_csrf:
            response.set_cookie(CSRF_COOKIE, new_csrf, httponly=True, secure=settings.cookie_secure,
                                samesite="strict", path="/")
        return response


def client_ip(request: Request) -> str:
    """
    The visitor's address, for rate limits only.
    Behind web01's Apache: X-Secrets-Client, which Apache sets from %{REMOTE_ADDR} (mod_remoteip has already
    replaced it with the client address b-gw recorded). Without a local proxy: the last X-Forwarded-For entry,
    the one b-gw added. Entries further left were sent by the client and are never used.
    """
    hops = _forwarded(request)
    peer = request.client.host if request.client else ""
    if settings.behind_local_proxy:
        if came_via_gateway(request):
            client = request.headers.get(settings.client_header, "").strip() or (hops[-1] if hops else "")
            # b-gw always adds X-Forwarded-For; if it didn't, the "client" would be b-gw itself.
            return "unknown" if not client or client in settings.proxies else client
    elif peer in settings.proxies and hops:
        return hops[-1]
    if settings.dev_mode and hops:
        return hops[-1]
    return peer or "?"


def check_origin(request: Request) -> None:
    """
    State-changing requests must come from our own pages (on top of the CSRF token).

    Browsers may send "Origin: null" for same-site form posts (e.g. under some referrer policies or privacy
    settings), so "null" or a missing Origin is not a refusal by itself: then Sec-Fetch-Site decides, and
    without that header the CSRF token alone applies. A request that clearly comes from elsewhere is refused.
    """
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site in ("cross-site", "same-site"):
        raise HTTPException(status_code=403, detail=i18n._("This request didn't come from this site."))
    origin = request.headers.get("origin")
    if origin in (None, "null"):
        return  # fetch_site is "same-origin", "none" (typed/bookmarked) or absent; the CSRF token still applies
    allowed = "{0.scheme}://{0.netloc}".format(urlsplit(settings.base_url))
    if origin != allowed and not (settings.dev_mode and urlsplit(origin).hostname in ("localhost", "127.0.0.1")):
        raise HTTPException(status_code=403, detail=i18n._("This request didn't come from this site."))


def check_csrf(request: Request, submitted: str | None) -> None:
    check_origin(request)
    expected = request.cookies.get(CSRF_COOKIE)
    if not expected or not submitted or not secrets.compare_digest(expected, submitted):
        raise HTTPException(
            status_code=403,
            detail=i18n._("The page was open too long or cookies are blocked. Please reload the page and try again."),
        )


async def check_csrf_header(request: Request) -> None:
    """For JSON API calls: the token travels in the X-CSRF-Token header."""
    check_csrf(request, request.headers.get("x-csrf-token"))


def browser_family(user_agent: str | None) -> str:
    """Coarse browser + OS for the activity log, e.g. 'Firefox on Windows'. No version numbers."""
    ua = user_agent or ""
    if "Edg/" in ua:
        b = "Edge"
    elif "OPR/" in ua or "Opera" in ua:
        b = "Opera"
    elif "Firefox/" in ua:
        b = "Firefox"
    elif "Chrome/" in ua or "CriOS" in ua:
        b = "Chrome"
    elif "Safari/" in ua:
        b = "Safari"
    else:
        return ""        # shown as "unknown browser" in the reader's language
    if "iPhone" in ua or "iPad" in ua:
        os_ = "iOS"
    elif "Android" in ua:
        os_ = "Android"
    elif "Windows" in ua:
        os_ = "Windows"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os_ = "macOS"
    elif "Linux" in ua:
        os_ = "Linux"
    else:
        return b
    return f"{b} / {os_}"
