"""The FastAPI application: uvicorn nxsecrets.app:app --host 127.0.0.1 --port PORT --proxy-headers --forwarded-allow-ips 127.0.0.1"""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from starlette.exceptions import HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from . import accounts, admin, api, incoming, links, pages
from .config import settings
from .db import migrate
from .i18n import _
from .web import Headers

logging.basicConfig(level=settings.log_level, format="%(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("nxsecrets.app")


class ServerError(BaseHTTPMiddleware):
    """Unexpected errors get the app's own page (header, way back, security headers, language) instead of a bare
    "Internal Server Error". A middleware inside Headers rather than exception_handler(Exception): Starlette runs
    that handler outside all middleware, where the security headers and the visitor's language are gone."""

    async def dispatch(self, request: Request, call_next):
        try:
            return await call_next(request)
        except Exception:
            logger.exception("Unhandled error on %s %s", request.method, request.url.path)
            if request.url.path.startswith("/api/"):
                return JSONResponse({"error": "server", "message": _("Something went wrong. Please try again.")}, status_code=500)
            return pages.error_page(request, 500, _("Something went wrong on our side. Please try again in a moment."))


@asynccontextmanager
async def lifespan(app: FastAPI):
    migrate()
    yield


def create_app() -> FastAPI:
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(ServerError)             # innermost: catches what the routes raise
    app.add_middleware(accounts.SilentSignIn)   # inside Headers: its redirect gets the security headers too
    app.add_middleware(Headers)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(api.router)
    app.include_router(pages.router)
    app.include_router(accounts.router)
    app.include_router(links.router)
    app.include_router(incoming.router)
    app.include_router(admin.router)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "http", "message": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        if exc.status_code == 404:
            return pages.not_found(request)
        texts = {405: _("This page doesn't exist.")}
        message = texts.get(exc.status_code, exc.detail if isinstance(exc.detail, str) else _("Something went wrong."))
        return pages.error_page(request, exc.status_code, message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "invalid", "message": _("The request was not accepted. Please reload the page and try again.")}, status_code=422)
        return pages.error_page(request, 400, _("Some required information is missing. Please go back and try again."))

    return app


app = create_app()
