"""
Checks that static/js/crypto.js and the Python mirror (tests/client_crypto.py) agree,
using a real browser (headless Edge or Chrome). Not part of pytest because it needs a browser:

    python tests/js_interop.py [path-to-browser]

1. Python creates a link (with passphrase); the browser derives auth and decrypts it.
2. The browser creates a link (with passphrase, 600 000 iterations); Python checks probe/auth and decrypts.
3. The browser wraps a link key for a recipient's browser (Incoming page); Python unwraps it.
"""
import hashlib
import http.server
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, str(pathlib.Path(__file__).parent))
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from client_crypto import auth, create_link, decrypt, new_device, probe, unwrap_key  # noqa: E402

from nxsecrets.util import b64u_decode, hkdf  # noqa: E402

ROOT = pathlib.Path(__file__).parent.parent
BROWSER = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

PAGE = """<!doctype html><meta charset="utf-8"><pre id="out">running</pre>
<script type="module">
import { createLinks, openerFor, probeFor, b64u, unb64u, newDevice, wrapKey, unwrapKey } from "./crypto.js";
const v = await (await fetch("./vector.json")).json();
const out = {};
try {
  const op = await openerFor(v.k1, v.passphrase, v.salt, v.kdf_iter);
  out.js_auth = op.auth;
  out.js_probe = b64u(await probeFor(unb64u(v.k1)));
  out.js_plain = await op.decrypt(v.ciphertext, v.iv);
  const [lk] = await createLinks({ v: 1, s: "von JS: äöü €", m: "Nachricht" }, { passphrase: "Pässwort" });
  out.created = lk;
  out.js_wrapped = await wrapKey(v.k1, v.id, v.device);
  const own = await newDevice();
  out.js_roundtrip = await unwrapKey(await wrapKey(v.k1, v.id, own), v.id, own);
  out.private_key_locked = await crypto.subtle.exportKey("pkcs8", own.privateKey).then(() => false, () => true);
} catch (e) { out.error = String(e); }
await fetch("./result", { method: "POST", body: JSON.stringify(out) });
</script>"""


def main() -> int:
    payload = {"v": 1, "s": "von Python: t7#Kq2vR!mZ9wPc4 ✓", "m": "Hallo"}
    link = create_link(payload, passphrase="korrekt pferd")
    device = new_device()
    vector = dict(link["body"], k1=link["k1"], passphrase="korrekt pferd", device={"id": device["id"], "key": device["key"]})

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="interop-"))
    shutil.copy(ROOT / "nxsecrets/static/js/crypto.js", tmp / "crypto.js")
    (tmp / "vector.json").write_text(json.dumps(vector), encoding="utf-8")
    (tmp / "index.html").write_text(PAGE, encoding="utf-8")

    results: list[dict] = []
    done = threading.Event()

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(tmp), **kw)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            results.append(json.loads(body))
            self.send_response(204)
            self.end_headers()
            done.set()

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://localhost:{server.server_address[1]}/index.html"
    profile = tempfile.mkdtemp(prefix="interop-profile-")
    browser = subprocess.Popen([BROWSER, "--headless=new", "--disable-gpu", f"--user-data-dir={profile}", url],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not done.wait(90):
            print("Browser produced no result within 90 s")
            return 1
    finally:
        browser.kill()
        server.shutdown()
    res = results[0]
    if "error" in res:
        print("JS error:", res["error"])
        return 1

    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + name)
        ok &= bool(cond)

    # 1. Python -> JS
    check("JS probe matches Python", res["js_probe"] == probe(link["k1"]))
    check("JS auth matches Python", res["js_auth"] == auth(link["k1"], "korrekt pferd", vector["salt"]))
    check("JS decrypts Python ciphertext", res["js_plain"] == payload)

    # 2. JS -> Python (as the server would check it, then as a recipient would decrypt it)
    c = res["created"]
    b = c["body"]
    check("JS link id is 16 bytes", len(b64u_decode(b["id"])) == 16 and b["id"] == c["id"])
    check("JS probe_hash = SHA-256(HKDF(k1, probe))",
          b64u_decode(b["probe_hash"]) == hashlib.sha256(hkdf(b64u_decode(c["k1"]), b"secrets/v1/probe")).digest())
    py_auth = auth(c["k1"], "Pässwort", b["salt"], b["kdf_iter"])
    check("JS auth_hash matches Python auth", b64u_decode(b["auth_hash"]) == hashlib.sha256(b64u_decode(py_auth)).digest())
    plain = decrypt(c["k1"], b["ciphertext"], b["iv"], "Pässwort", b["salt"], b["kdf_iter"])
    check("Python decrypts JS ciphertext", plain == {"v": 1, "s": "von JS: äöü €", "m": "Nachricht"})
    check("JS uses 600 000 iterations", b["kdf_iter"] == 600_000)

    # 3. Incoming: a key wrapped by the sender's browser opens with the device's private key, which can't be read out
    check("Python unwraps the key JS wrapped", unwrap_key(res["js_wrapped"], link["id"], device) == link["k1"])
    check("JS unwraps its own", res["js_roundtrip"] == link["k1"])
    check("private key is not extractable", res["private_key_locked"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
