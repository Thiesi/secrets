"""
Lists texts that need a German translation, and German entries nobody uses any more.

    python tools/i18n_check.py            report
    python tools/i18n_check.py --json     missing texts as a JSON skeleton (for translating)
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "bihsecrets"
PATTERNS = [
    # _("..."), gettext("...", lang) and t("...") with single or double quotes; Python/JS escapes are kept as written.
    re.compile(r'''(?:(?<![\w.])|(?<=i18n\.))(?:_|gettext|t)\(\s*"((?:[^"\\]|\\.)*)"'''),
    re.compile(r"""(?:(?<![\w.])|(?<=i18n\.))(?:_|gettext|t)\(\s*'((?:[^'\\]|\\.)*)'"""),
]
# Texts used through a lookup table rather than a literal call.
TABLE_FILES = {"pages.py": "DONE", "api.py": "GONE_MESSAGES", "links.py": ("KIND_LABELS", "EVENT_TEXT"), "admin.py": "ADMIN_MESSAGES"}


def unescape(s: str) -> str:
    return s.encode("utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8") if "\\" in s else s


def collect() -> set[str]:
    found: set[str] = set()
    for path in list(ROOT.rglob("*.py")) + list(ROOT.rglob("*.html")) + list((ROOT / "static/js").glob("*.js")):
        text = path.read_text(encoding="utf-8")
        for pat in PATTERNS:
            found.update(unescape(m) for m in pat.findall(text))
        names = TABLE_FILES.get(path.name)
        if names:
            for name in (names if isinstance(names, tuple) else (names,)):
                block = re.search(name + r"\s*=\s*\{(.*?)\n\}", text, re.S)
                if block:
                    # values: the last string literal of each entry
                    for line in block.group(1).splitlines():
                        strings = re.findall(r'"((?:[^"\\]|\\.)*)"', line)
                        if strings:
                            found.add(unescape(strings[-1]))
    # JS symbol names used via t(SYM[ch] ...)
    js = (ROOT / "static/js/common.js").read_text(encoding="utf-8")
    sym = re.search(r"const SYM = \{(.*?)\};", js, re.S)
    if sym:
        found.update(re.findall(r':\s*"([^"]+)"', sym.group(1)))
    return {s for s in found if s.strip() and len(s) > 1 and s != ": "}


def main() -> int:
    used = collect()
    de = json.loads((ROOT / "locales/de.json").read_text(encoding="utf-8"))
    missing = sorted(used - de.keys())
    unused = sorted(de.keys() - used)
    if "--json" in sys.argv:
        print(json.dumps({k: "" for k in missing}, ensure_ascii=False, indent=1))
        return 0
    print(f"{len(used)} texts, {len(de)} German entries, {len(missing)} missing, {len(unused)} unused")
    for k in missing:
        print("  missing:", k)
    for k in unused:
        print("  unused: ", k)
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
