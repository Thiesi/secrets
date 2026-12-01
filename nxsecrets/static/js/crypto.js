// Link protocol v1. Everything runs here, in the browser.
//
//   link   = https://secrets.bihealth.org/s/<id>#<k1>      id: 16 random bytes, k1: 32 random bytes
//   ikm    = k1  or  k1 ‖ PBKDF2-SHA-256(passphrase, salt, 600 000)
//   probe  = HKDF(k1,  "bih-secrets/v1/probe")   proves you hold the full link
//   key    = HKDF(ikm, "bih-secrets/v1/key")     AES-256-GCM, AAD "bih-secrets/v1"
//   auth   = HKDF(ikm, "bih-secrets/v1/auth")    proves the passphrase as well
//
// The server gets ciphertext, iv, salt and SHA-256 of probe and auth; never k1 or the passphrase.

const enc = new TextEncoder();
const dec = new TextDecoder();
const AAD = enc.encode("bih-secrets/v1");
export const KDF_ITERATIONS = 600_000;

export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

export function b64u(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("bad encoding");
  let s = text.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function hkdf(ikm, info) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) }, key, 256);
  return new Uint8Array(bits);
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function pbkdf2(passphrase, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256));
}

async function aesKey(ikm, usage) {
  const raw = await hkdf(ikm, "bih-secrets/v1/key");
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, [usage]);
}

export const probeFor = (k1) => hkdf(k1, "bih-secrets/v1/probe");

/**
 * Encrypt one payload into `count` independent links (one per recipient).
 * The passphrase stretching (slow on purpose) runs once and is shared; every link has its own k1.
 * Returns [{ id, k1, body }] where body is what the server stores.
 */
export async function createLinks(payload, { passphrase = "", count = 1 } = {}) {
  const plaintext = enc.encode(JSON.stringify(payload));
  const salt = passphrase ? randomBytes(16) : null;
  const stretched = passphrase ? await pbkdf2(passphrase, salt, KDF_ITERATIONS) : null;
  const out = [];
  for (let i = 0; i < count; i++) {
    const id = b64u(randomBytes(16));
    const k1 = randomBytes(32);
    const ikm = stretched ? concat(k1, stretched) : k1;
    const iv = randomBytes(12);
    const key = await aesKey(ikm, "encrypt");
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: AAD }, key, plaintext));
    out.push({
      id,
      k1: b64u(k1),
      body: {
        id,
        ciphertext: b64u(ciphertext),
        iv: b64u(iv),
        salt: salt ? b64u(salt) : null,
        kdf_iter: salt ? KDF_ITERATIONS : null,
        probe_hash: b64u(await sha256(await probeFor(k1))),
        auth_hash: b64u(await sha256(await hkdf(ikm, "bih-secrets/v1/auth"))),
      },
    });
  }
  return out;
}

/** Recipient side: what to send for the reveal, plus the key to decrypt the answer. */
export async function openerFor(k1Text, passphrase, salt, iterations) {
  const k1 = unb64u(k1Text);
  const ikm = salt ? concat(k1, await pbkdf2(passphrase, unb64u(salt), iterations)) : k1;
  return {
    auth: b64u(await hkdf(ikm, "bih-secrets/v1/auth")),
    async decrypt(ciphertext, iv) {
      const key = await aesKey(ikm, "decrypt");
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64u(iv), additionalData: AAD }, key, unb64u(ciphertext));
      return JSON.parse(dec.decode(plain));
    },
  };
}
