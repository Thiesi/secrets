"""
Layout checks and full-page screenshots at desktop and phone size (device emulation in headless Edge/Chrome),
against a running dev server (or BASE_URL=https://secrets.networkxxiii.de for the live site):

    python tests/mobile_shots.py OUTDIR [browser]        exit code 1 if a layout check fails

Writes OUTDIR/mobile-<page>[-dark].png. "-dark" emulates Chrome's automatic dark mode for websites
(what phones with "dark mode for web pages" show).
"""
import asyncio
import base64
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.request

import websockets

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from e2e_browser import PORT, Page  # noqa: E402

import os

BASE = os.environ.get("BASE_URL", "http://localhost:8000")
OUT = pathlib.Path(sys.argv[1])
BROWSER = sys.argv[2] if len(sys.argv) > 2 else r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
FAILED: list = []
PAGES = {"generate": "/", "how": "/how", "reveal": "/s/AAAAAAAAAAAAAAAAAAAAAA#" + "A" * 43, "error": "/nowhere"}


async def shoot():
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/json/new?about:blank", method="PUT")
    target = json.loads(urllib.request.urlopen(req).read())
    page = Page(await websockets.connect(target["webSocketDebuggerUrl"], max_size=None))
    for d in ("Page", "Runtime"):
        await page.send(f"{d}.enable")
    await page.send("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=2, mobile=True)
    await page.send("Emulation.setUserAgentOverride",
                    userAgent="Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36")
    # Layout checks on the generator page: desktop shows the type list, phones the dropdown, and the generator
    # card starts near the top either way (regression: the dropdown leaked into the desktop grid, 26 Nov).
    visible = "(s => { const e = document.querySelector(s); return !!e && getComputedStyle(e).display !== 'none'; })"
    # Phones: the station header (two rows) and page head sit above the generator, so it starts lower there.
    for width, mobile, nav, select, top in ((1360, False, True, False, 450), (390, True, False, True, 560)):
        await page.send("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1, mobile=mobile)
        await page.goto(BASE + "/")
        await asyncio.sleep(0.5)
        got_nav = await page.js(visible + "('#gen-nav')")
        got_select = await page.js(visible + "('.gen-select')")
        card_top = await page.js("document.querySelector('#gen-title').getBoundingClientRect().top")
        ok = got_nav == nav and got_select == select and card_top < top
        FAILED.extend([] if ok else [width])
        print(f"{'PASS' if ok else 'FAIL'} layout at {width}px: type list {got_nav}, dropdown {got_select}, generator at {card_top:.0f}px")
    await page.send("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=2, mobile=True)
    for dark in (False, True):
        await page.send("Emulation.setAutoDarkModeOverride", enabled=dark)
        for name, path in PAGES.items():
            await page.goto(BASE + path)
            await asyncio.sleep(0.8)
            width = await page.js("document.documentElement.scrollWidth")
            shot = await page.send("Page.captureScreenshot", format="png", captureBeyondViewport=True)
            fn = OUT / f"mobile-{name}{'-dark' if dark else ''}.png"
            fn.write_bytes(base64.b64decode(shot["data"]))
            print(f"{fn.name}: page width {width}px" + ("  <-- wider than the screen!" if width > 390 else ""))
    await page.ws.close()


def main() -> int:
    profile = tempfile.mkdtemp(prefix="mobile-")
    proc = subprocess.Popen([BROWSER, "--headless=new", "--disable-gpu", f"--remote-debugging-port={PORT}",
                             f"--user-data-dir={profile}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json/version")
                break
            except OSError:
                time.sleep(0.2)
        asyncio.run(shoot())
        return 1 if FAILED else 0
    finally:
        proc.kill()


if __name__ == "__main__":
    sys.exit(main())
