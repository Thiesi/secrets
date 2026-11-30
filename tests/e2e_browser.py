"""
End-to-end check in a real browser (headless Edge/Chrome via the DevTools protocol), against a running dev server:

    uvicorn bihsecrets.app:app --port 8000      (with .env.dev)
    python tests/e2e_browser.py [browser]

1. Generator page: pick "Passphrase", create an anonymous one-time link with a passphrase.
2. Open the link in a fresh browser context: wrong passphrase -> error, right one -> the same secret.
3. Open it again -> "no longer available". Also fails on any JavaScript error or CSP violation.
"""
import asyncio
import json
import subprocess
import sys
import tempfile
import time
import urllib.request

import websockets

BASE = "http://localhost:8000"
BROWSER = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
PORT = 9333


class Page:
    def __init__(self, ws):
        self.ws, self.n, self.errors = ws, 0, []

    async def send(self, method, **params):
        self.n += 1
        my = self.n
        await self.ws.send(json.dumps({"id": my, "method": method, "params": params}))
        while True:
            msg = json.loads(await self.ws.recv())
            if msg.get("method") == "Runtime.exceptionThrown":
                self.errors.append(msg["params"]["exceptionDetails"].get("exception", {}).get("description", "exception"))
            entry = msg.get("params", {}).get("entry", {}) if msg.get("method") == "Log.entryAdded" else {}
            # Expected HTTP answers (403 wrong passphrase, 410 gone) show up as network log entries: not JS errors.
            if entry.get("level") == "error" and entry.get("source") != "network":
                self.errors.append(entry["text"])
            if msg.get("id") == my:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg.get("result", {})

    async def js(self, expr):
        r = await self.send("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"])
        return r["result"].get("value")

    async def wait(self, expr, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            if await self.js(expr):
                return
            await asyncio.sleep(0.2)
        raise TimeoutError(expr)

    async def goto(self, url):
        await self.send("Page.navigate", url=url)
        await self.wait("document.readyState === 'complete'")


async def new_page():
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/json/new?about:blank", method="PUT")
    target = json.loads(urllib.request.urlopen(req).read())
    ws = await websockets.connect(target["webSocketDebuggerUrl"], max_size=None)
    page = Page(ws)
    for domain in ("Page", "Runtime", "Log"):
        await page.send(f"{domain}.enable")
    return page


async def run() -> int:
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name)
        ok &= bool(cond)

    sender = await new_page()
    await sender.goto(BASE + "/")
    await sender.wait("!document.querySelector('#anon-allowed').hidden")          # eligibility probe answered 204
    await sender.js("document.querySelector('[data-gen=passphrase]').click()")
    await sender.wait("document.querySelector('#gen-title').textContent === 'Passphrase' && document.querySelector('#out').textContent.includes('-')")
    secret = await sender.js("document.querySelector('#out').textContent")
    words = set((await sender.js("fetch('/static/wordlists/eff_large.txt').then(r => r.text())")).split())
    parts = [w.rstrip("0123456789").lower() for w in secret.split("-")]
    check("passphrase generated from the EFF list", len(secret) > 15 and sum(p in words for p in parts) >= 4)
    await sender.js("document.querySelector('#share-form [name=passphrase]').value = 'korrekt pferd'")
    await sender.js("document.querySelector('#share-form button[type=submit]').click()")
    await sender.wait("!document.querySelector('#result').hidden", timeout=60)   # PBKDF2 600k runs here
    url = await sender.js("document.querySelector('#result-links code').textContent")
    check("link has id and key", "/s/" in url and "#" in url and len(url.split("#")[1]) == 43)
    check("no JS errors on the generator page", not sender.errors)

    recipient = await new_page()
    await recipient.goto(url)
    await recipient.wait("!document.querySelector('#state-ready').hidden")
    check("reveal page asks for the passphrase", await recipient.js("!document.querySelector('#pass-field').hidden"))
    await recipient.js("document.querySelector('#reveal-form [name=passphrase]').value = 'falsch'")
    await recipient.js("document.querySelector('#reveal-form button').click()")
    await recipient.wait("!document.querySelector('#reveal-error').hidden", timeout=60)
    err = await recipient.js("document.querySelector('#reveal-error').textContent")
    check("wrong passphrase is refused without using up the view", "4" in err)
    await recipient.js("document.querySelector('#reveal-form [name=passphrase]').value = 'korrekt pferd'")
    await recipient.js("document.querySelector('#reveal-form button').click()")
    await recipient.wait("!document.querySelector('#state-revealed').hidden", timeout=60)
    shown = await recipient.js("document.querySelector('#secret').textContent")
    check("recipient sees the same secret", shown == secret)
    check("key removed from the address bar", "#" not in await recipient.js("location.href"))
    check("no JS errors on the reveal page", not recipient.errors)

    again = await new_page()
    await again.goto(url)
    await again.wait("!document.querySelector('#state-gone').hidden")
    check("second visit: no longer available", "no longer available" in await again.js("document.querySelector('#gone-title').textContent"))
    # A real form post (registration): regression for "Origin: null" refused at go-live.
    form = await new_page()
    await form.goto(BASE + "/register")
    await form.js("""(() => { const f = document.querySelector('form[action="/register"]');
        f.email.value = 'e2e.test' + Date.now() + '@charite.de'; f.name.value = 'E2E Test';
        f.password.value = 'lange-sichere-passphrase-42'; f.submit(); })()""")
    await form.wait("location.pathname === '/login' || document.title.includes('Error') || document.body.innerText.includes('didn')", timeout=30)
    check("registration form is accepted (form post, real browser)", await form.js("location.search.includes('done=registered')"))
    await form.ws.close()
    for p in (sender, recipient, again):
        await p.ws.close()
    if not ok:
        print("errors:", sender.errors, recipient.errors, again.errors)
    return 0 if ok else 1


def main() -> int:
    profile = tempfile.mkdtemp(prefix="e2e-")
    proc = subprocess.Popen([BROWSER, "--headless=new", "--disable-gpu", f"--remote-debugging-port={PORT}",
                             f"--user-data-dir={profile}", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json/version")
                break
            except OSError:
                time.sleep(0.2)
        return asyncio.run(run())
    finally:
        proc.kill()


if __name__ == "__main__":
    sys.exit(main())
