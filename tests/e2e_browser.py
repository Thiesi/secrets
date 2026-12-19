"""
End-to-end check in a real browser (headless Edge/Chrome via the DevTools protocol), against a running dev server:

    uvicorn nxsecrets.app:app --port 8000      (with .env.dev)
    python tests/e2e_browser.py [browser]

1. Sign in through the development stand-in for the login service (a real form post), pick "Passphrase",
   create a one-time link with a passphrase.
2. Open the link in a fresh browser context: wrong passphrase -> error, right one -> the same secret.
3. Open it again -> "no longer available".
4. Incoming: a second member, in a browser of their own, waits on the Incoming page; a secret mailed to them
   appears there by itself and opens without the mail. Also fails on any JavaScript error or CSP violation.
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


async def new_page(own_browser=False):
    """own_browser: a separate browser context, i.e. someone else's cookies and storage."""
    if own_browser:
        version = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json/version").read())
        root = Page(await websockets.connect(version["webSocketDebuggerUrl"], max_size=None))
        context = (await root.send("Target.createBrowserContext"))["browserContextId"]
        target_id = (await root.send("Target.createTarget", url="about:blank", browserContextId=context))["targetId"]
        url = f"ws://127.0.0.1:{PORT}/devtools/page/{target_id}"
    else:
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}/json/new?about:blank", method="PUT")
        url = json.loads(urllib.request.urlopen(req).read())["webSocketDebuggerUrl"]
    ws = await websockets.connect(url, max_size=None)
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
    await sender.goto(BASE + "/login")
    # A real form post: regression for "Origin: null" refused at the first go-live.
    await sender.js("document.querySelector('form[action=\"/login/dev\"]').submit()")
    await sender.wait("location.pathname === '/' && !!document.querySelector('#share-form[data-mode=user]')", timeout=30)
    check("signed in (form post, real browser)", await sender.js("!!document.querySelector('form[action=\"/logout\"]')"))
    await sender.wait("document.querySelector('#out').textContent.length > 0")      # the page script is running
    await sender.js("document.querySelector('[data-gen=passphrase]').click()")
    await sender.wait("document.querySelector('#gen-title').textContent === 'Passphrase' && document.querySelector('#out').textContent.split('-').length >= 5")
    secret = await sender.js("document.querySelector('#out').textContent")
    words = set((await sender.js("fetch('/static/wordlists/eff_large.txt').then(r => r.text())")).split())
    parts = [w.rstrip("0123456789").lower() for w in secret.split("-")]
    check("passphrase generated from the EFF list", len(secret) > 15 and sum(p in words for p in parts) >= 4)
    await sender.js("document.querySelector('#share-form [name=passphrase]').value = 'korrekt pferd'")
    await sender.js("document.querySelector('#share-form button[value=link]').click()")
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

    # Incoming: Kim waits on the page while the sender mails two secrets, one of them with a passphrase.
    kim = await new_page(own_browser=True)
    await kim.goto(BASE + "/login?next=/incoming")
    await kim.js("""(f => { f.email.value = 'kim@networkxxiii.de'; f.name.value = 'Kim Park'; f.submit(); })(document.querySelector('form[action="/login/dev"]'))""")
    await kim.wait("location.pathname === '/incoming' && !!document.querySelector('#empty') && !document.querySelector('#empty').hidden")
    check("Incoming: nothing waiting yet", await kim.js("document.querySelectorAll('#items .incoming').length === 0"))

    async def mail(text, passphrase=""):
        await sender.goto(BASE + "/")
        await sender.wait("document.querySelector('#out').textContent.length > 0")
        await sender.js("document.querySelector('[data-gen=own]').click()")
        await sender.js(f"""(f => {{ document.querySelector('#own-text').value = {json.dumps(text)};
            f.recipients.value = 'kim@networkxxiii.de'; f.passphrase.value = {json.dumps(passphrase)};
            f.message.value = 'For the new server';
            f.querySelector('button[value=send]').click(); }})(document.querySelector('#share-form'))""")
        await sender.wait("!document.querySelector('#result').hidden", timeout=60)

    await mail("first-secret-42")
    started = time.time()
    await kim.wait("document.querySelectorAll('#items .incoming').length === 1", timeout=15)
    check(f"Incoming: appears by itself ({time.time() - started:.1f} s after sending)", (await kim.js("document.title")).startswith("(1) "))
    check("Incoming: nothing revealed without a click", "first-secret-42" not in await kim.js("document.body.textContent"))
    await kim.js("document.querySelector('#items .incoming form button').click()")
    await kim.wait("document.querySelector('#items [data-x=secret]').textContent === 'first-secret-42'")
    check("Incoming: opens without the mail", await kim.js("document.querySelector('#items [data-x=message-text]').textContent") == "For the new server")
    await mail("second-secret-43", "korrekt pferd")
    await kim.wait("document.querySelectorAll('#items .incoming').length === 2", timeout=15)
    check("Incoming: an open secret stays while new ones arrive", await kim.js("document.querySelectorAll('#items .incoming')[1].querySelector('[data-x=secret]').textContent") == "first-secret-42")
    first = "document.querySelector('#items .incoming')"
    await kim.js(f"(f => {{ f.passphrase.value = 'falsch'; f.querySelector('button').click(); }})({first}.querySelector('form'))")
    await kim.wait(f"!{first}.querySelector('[data-x=error]').hidden", timeout=60)
    check("Incoming: wrong passphrase is refused", "4" in await kim.js(f"{first}.querySelector('[data-x=error]').textContent"))
    await kim.js(f"(f => {{ f.passphrase.value = 'korrekt pferd'; f.querySelector('button').click(); }})({first}.querySelector('form'))")
    await kim.wait(f"{first}.querySelector('[data-x=secret]').textContent === 'second-secret-43'", timeout=60)
    await kim.js("document.querySelectorAll('#items [data-x=done]').forEach(b => b.click())")
    check("Incoming: empty again after Done", await kim.js("!document.querySelector('#empty').hidden && !document.title.startsWith('(')"))

    # Opened elsewhere while Kim watches: says so instead of just vanishing.
    await mail("third-secret-44")
    await kim.wait("document.querySelectorAll('#items .incoming').length === 1", timeout=15)
    url = await sender.js("document.querySelector('#result-links code').textContent")
    await again.goto("about:blank")
    await again.goto(url)
    await again.wait("!document.querySelector('#state-ready').hidden")
    await again.js("document.querySelector('#reveal-form button').click()")
    await again.wait("!document.querySelector('#state-revealed').hidden")
    await kim.wait("!document.querySelector('#items [data-x=gone]').hidden", timeout=15)
    check("Incoming: says when a secret was opened elsewhere", "opened somewhere else" in await kim.js("document.querySelector('#items [data-x=gone-text]').textContent"))
    check("no JS errors on the Incoming page", not kim.errors)

    for p in (sender, recipient, again, kim):
        await p.ws.close()
    if not ok:
        print("errors:", sender.errors, recipient.errors, again.errors, kim.errors)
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
