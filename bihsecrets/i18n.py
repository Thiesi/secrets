"""
German/English. Texts are written in English in the code and templates
(``_("Copy")``); locales/de.json maps them to German. A missing German text
falls back to English, so nothing ever shows a key.

The language comes from the ``lang`` cookie (language switcher), otherwise
from the browser's Accept-Language, otherwise English.
"""
import contextvars
import json
from functools import lru_cache
from pathlib import Path

LANGS = ("en", "de")
current: contextvars.ContextVar[str] = contextvars.ContextVar("bihsecrets_lang", default="en")


@lru_cache
def catalog(lang: str) -> dict[str, str]:
    if lang == "en":
        return {}
    path = Path(__file__).parent / "locales" / f"{lang}.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def gettext(text: str, lang: str | None = None, **kw) -> str:
    out = catalog(lang or current.get()).get(text) or text
    return out.format(**kw) if kw else out


_ = gettext


def pick(cookie: str | None, accept_language: str | None) -> str:
    if cookie in LANGS:
        return cookie
    for part in (accept_language or "").split(","):
        code = part.split(";")[0].strip().lower()[:2]
        if code in LANGS:
            return code
    return "en"


def js_strings(keys: list[str], lang: str) -> dict[str, str]:
    """Texts the page's scripts need, handed over as a JSON block (no inline script)."""
    return {k: gettext(k, lang) for k in keys}
