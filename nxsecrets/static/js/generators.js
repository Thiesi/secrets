// Secret generators. All randomness: crypto.getRandomValues with rejection sampling (no modulo bias).
import { t } from "./common.js";

export function randInt(n) {
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % n;
}
const pick = (s) => s[randInt(s.length)];
const randStr = (len, pool) => Array.from({ length: len }, () => pick(pool)).join("");
const bytes = (n) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b, upper) => { const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join(""); return upper ? h.toUpperCase() : h; };
const b64 = (b, url) => { const s = btoa(String.fromCharCode(...b)); return url ? s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : s; };
function shuffle(a) { for (let i = a.length - 1; i > 0; i--) { const j = randInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; }
function base32(b) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, val = 0, out = "";
  for (const x of b) { val = (val << 8) | x; bits += 8; while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += A[(val << (5 - bits)) & 31];
  return out;
}

const LOWER = "abcdefghijklmnopqrstuvwxyz", UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", DIGITS = "0123456789";
const SYMBOLS = "!#$%&*+-=?@^_";
const AMBIG = /[0O1lIo|]/g;
const strip = (s, re) => s.replace(re, "");
const ALNUM = LOWER + UPPER + DIGITS;

// EFF large word list (7,776 words, CC BY 3.0 US, https://www.eff.org/dice), loaded once.
let WORDS = null;
export async function loadWords() {
  if (!WORDS) {
    const res = await fetch("/static/wordlists/eff_large.txt");
    WORDS = (await res.text()).split("\n").map((w) => w.trim()).filter(Boolean);
  }
  return WORDS;
}

// opts: [{id, label, type: range|checks|seg|select, ...}]
export function generators() {
  return {
    password: {
      title: t("Password"), desc: t("Random characters from the classes you pick."),
      opts: [
        { id: "len", label: t("Length"), type: "range", min: 8, max: 64, val: 16 },
        { id: "cls", label: t("Characters"), type: "checks", items: [["lower", "a–z", 1], ["upper", "A–Z", 1], ["digits", "0–9", 1], ["symbols", "!#$%…", 1], ["noamb", t("No look-alikes (0 O 1 l I)"), 1]] },
      ],
      gen(o) {
        let pools = [];
        if (o.lower) pools.push(LOWER); if (o.upper) pools.push(UPPER); if (o.digits) pools.push(DIGITS); if (o.symbols) pools.push(SYMBOLS);
        if (!pools.length) pools = [LOWER];
        if (o.noamb) pools = pools.map((p) => strip(p, AMBIG));
        const all = pools.join("");
        const chars = pools.map((p) => pick(p));          // one of each selected class
        while (chars.length < o.len) chars.push(pick(all));
        return { value: shuffle(chars).join(""), bits: o.len * Math.log2(all.length) };
      },
    },
    initial: {
      title: t("Initial account password"),
      desc: t("For new staff accounts: the same character classes as the AD's own initial passwords, at least as long, easy to type and to dictate."),
      opts: [
        { id: "len", label: t("Length"), type: "range", min: 11, max: 24, val: 12 },
        { id: "kb", label: t("Typing"), type: "checks", items: [["qwertz", t("No y/z (they swap if the keyboard layout is wrong)"), 1]] },
      ],
      gen(o) {
        let lo = strip(LOWER, AMBIG), up = strip(UPPER, AMBIG);
        const di = strip(DIGITS, AMBIG), sy = "+#-!=%";
        if (o.qwertz) { lo = lo.replace(/[yz]/g, ""); up = up.replace(/[YZ]/g, ""); }
        const all = lo + up + di + sy;
        const chars = [pick(lo), pick(up), pick(di), pick(sy)];
        while (chars.length < o.len) chars.push(pick(all));
        return { value: shuffle(chars).join(""), bits: o.len * Math.log2(all.length) };
      },
    },
    passphrase: {
      title: t("Passphrase"), desc: t("Random words from the EFF list (7,776 words): long, strong and easy to type."),
      needsWords: true,
      opts: [
        { id: "n", label: t("Words"), type: "range", min: 3, max: 10, val: 5 },
        { id: "sep", label: t("Separator"), type: "seg", items: [["-", "-"], [".", "."], ["_", "_"], [" ", t("space")]], val: "-" },
        { id: "x", label: t("Extras"), type: "checks", items: [["cap", t("Capitalise"), 1], ["num", t("Add a digit"), 1]] },
      ],
      gen(o) {
        let w = Array.from({ length: o.n }, () => pick(WORDS));
        if (o.cap) w = w.map((s) => s[0].toUpperCase() + s.slice(1));
        let bits = o.n * Math.log2(WORDS.length);
        if (o.num) { const i = randInt(w.length); w[i] += pick(DIGITS); bits += Math.log2(10 * o.n); }
        return { value: w.join(o.sep), bits };
      },
    },
    pin: {
      title: t("PIN"), desc: t("Digits only, e.g. for door codes, SIM cards or voicemail."),
      opts: [
        { id: "len", label: t("Digits"), type: "range", min: 4, max: 12, val: 6 },
        { id: "x", label: t("Rules"), type: "checks", items: [["notrivial", t("Avoid 1234, 0000, 1212 …"), 1]] },
      ],
      gen(o) {
        const trivial = (s) => /^(\d)\1+$/.test(s) || "01234567890".includes(s) || "09876543210".includes(s) || /^(\d\d)\1+$/.test(s);
        let v;
        do { v = randStr(o.len, DIGITS); } while (o.notrivial && trivial(v));
        return { value: v, bits: o.len * Math.log2(10) };
      },
    },
    wifi: {
      title: t("Wi-Fi (WPA2/WPA3)"), desc: t("Long enough for WPA2, without characters that are awkward to type on phones and TVs."),
      opts: [
        { id: "len", label: t("Length"), type: "range", min: 12, max: 63, val: 20 },
        { id: "x", label: t("Characters"), type: "checks", items: [["sym", t("Include symbols"), 0], ["noamb", t("No look-alikes"), 1]] },
      ],
      gen(o) {
        let pool = ALNUM + (o.sym ? "-_.+" : "");
        if (o.noamb) pool = strip(pool, AMBIG);
        return { value: randStr(o.len, pool), bits: o.len * Math.log2(pool.length) };
      },
    },
    apikey: {
      title: t("API key / token"), desc: t("Alphanumeric token with an optional prefix that makes keys recognisable (and findable by secret scanners)."),
      opts: [
        { id: "prefix", label: t("Prefix"), type: "select", items: [["", t("none")], ["bih_", "bih_"], ["api_", "api_"], ["sk_live_", "sk_live_"], ["sk_test_", "sk_test_"]], val: "" },
        { id: "len", label: t("Length (after prefix)"), type: "seg", items: [["24", "24"], ["32", "32"], ["48", "48"], ["64", "64"]], val: "32" },
      ],
      gen(o) { const n = +o.len; return { value: o.prefix + randStr(n, ALNUM), bits: n * Math.log2(62) }; },
    },
    hex: {
      title: t("Hex key"), desc: t("Random bytes as hexadecimal, e.g. for AES keys, HMAC keys or salts."),
      opts: [
        { id: "bits", label: t("Size"), type: "seg", items: [["128", "128 bit"], ["192", "192 bit"], ["256", "256 bit"], ["512", "512 bit"]], val: "256" },
        { id: "x", label: t("Format"), type: "checks", items: [["upper", t("Upper case"), 0]] },
      ],
      gen(o) { const n = +o.bits; return { value: hex(bytes(n / 8), o.upper), bits: n }; },
    },
    b64: {
      title: t("Base64 key"), desc: t("Random bytes as Base64, the usual format in configuration files."),
      opts: [
        { id: "n", label: t("Size"), type: "seg", items: [["16", "128 bit"], ["32", "256 bit"], ["64", "512 bit"]], val: "32" },
        { id: "x", label: t("Variant"), type: "checks", items: [["url", t("URL-safe (base64url, no padding)"), 0]] },
      ],
      gen(o) { const n = +o.n; return { value: b64(bytes(n), o.url), bits: n * 8 }; },
    },
    uuid: {
      title: t("UUID v4"), desc: t("Random identifier (122 random bits). Not a secret by itself, but handy for IDs and tokens."),
      opts: [], gen() { return { value: crypto.randomUUID(), bits: 122 }; },
    },
    jwt: {
      title: t("JWT / HMAC secret"), desc: t("Signing secret for HS256/384/512, base64url-encoded."),
      opts: [{ id: "bits", label: t("Algorithm"), type: "seg", items: [["256", "HS256"], ["384", "HS384"], ["512", "HS512"]], val: "256" }],
      gen(o) { const n = +o.bits; return { value: b64(bytes(n / 8), true), bits: n }; },
    },
    django: {
      title: t("Django SECRET_KEY"), desc: t("50 characters from Django's own alphabet, like get_random_secret_key()."),
      opts: [], gen() { const p = "abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*(-_=+)"; return { value: randStr(50, p), bits: 50 * Math.log2(p.length) }; },
    },
    laravel: {
      title: t("Laravel APP_KEY"), desc: t("32 random bytes in Laravel's base64: format."),
      opts: [], gen() { return { value: "base64:" + b64(bytes(32)), bits: 256 }; },
    },
    wordpress: {
      title: t("WordPress salts"), desc: t("The eight keys and salts for wp-config.php, 64 characters each."),
      multiline: true, opts: [],
      gen() {
        const p = ALNUM + "!@#$%^&*()-_[]{}<>~+=,.;:/?|";
        const names = ["AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"];
        const value = names.map((n) => `define('${n}', '${randStr(64, p.replace(/'/g, ""))}');`).join("\n");
        return { value, bits: 64 * Math.log2(p.length), bitsNote: t("per key") };
      },
    },
    backup: {
      title: t("Backup codes"), desc: t("A set of single-use recovery codes, e.g. for a shared admin account."),
      multiline: true,
      opts: [{ id: "n", label: t("Codes"), type: "seg", items: [["8", "8"], ["10", "10"], ["16", "16"]], val: "10" }],
      gen(o) {
        const p = strip(LOWER + DIGITS, AMBIG);
        const codes = Array.from({ length: +o.n }, () => randStr(4, p) + "-" + randStr(4, p));
        return { value: codes.join("\n"), bits: 8 * Math.log2(p.length), bitsNote: t("per code") };
      },
    },
    totp: {
      title: t("TOTP seed"), desc: t("160-bit base32 seed for an authenticator app (RFC 6238)."),
      opts: [], gen() { const s = base32(bytes(20)); return { value: s.match(/.{1,4}/g).join(" "), bits: 160 }; },
    },
    own: {
      title: t("Text or note to share"),
      desc: t("Share something you already have: an existing password, a configuration snippet, recovery codes. Up to 10 KB, encrypted in your browser."),
      own: true, opts: [], gen() { return { value: "", bits: 0 }; },
    },
  };
}

export function strength(bits) {
  if (bits >= 100) return [4, t("Very strong")];
  if (bits >= 72) return [3, t("Strong")];
  if (bits >= 50) return [2, t("Fair")];
  return [1, t("Weak")];
}
