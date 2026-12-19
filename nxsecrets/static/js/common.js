// Shared helpers: translations, API calls, copy, toast.

const strings = JSON.parse(document.getElementById("i18n")?.textContent || "{}");

/** Translate (texts are handed over by the server per page) and fill {placeholders}. */
export function t(text, vars = {}) {
  const out = strings[text] || text;
  return out.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : `{${k}}`));
}

/** A mail address the way people read it: the station's domain in capitals. Display only, never for sending. */
export const showAddress = (a) => a.replace(/@networkxxiii\.de$/i, "@NETWORKXXIII.de");

export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];

const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";

export class ApiError extends Error {
  constructor(status, data) {
    super(data?.message || data?.detail || t("Something went wrong. Please try again."));
    this.status = status;
    this.code = data?.error;
    this.data = data || {};
  }
}

/** POST JSON to our own API. Throws ApiError with the server's (translated) message. */
export async function postJSON(url, body) {
  let res;
  try {
    res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, { message: t("No connection to the server. Please check your network and try again.") });
  }
  let data = null;
  try { data = await res.json(); } catch { /* empty or HTML error page */ }
  if (!res.ok) {
    if (data && Array.isArray(data.detail)) data = { message: t("The request was not accepted. Please reload the page and try again.") };
    throw new ApiError(res.status, data);
  }
  return data;
}

let toastTimer;
export function toast(text) {
  const el = $("#toast");
  if (!el) return;
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 2200);
}

export async function copyText(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("Copied to clipboard"));
    if (button) {
      button.classList.add("copied");
      setTimeout(() => button.classList.remove("copied"), 1200);
    }
  } catch {
    toast(t("Copying failed. Please select the text and copy it by hand."));
  }
}

export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/** Digits and symbols marked up so look-alike characters are easier to tell apart. */
export function colorize(v) {
  return [...v].map((ch) => (/\d/.test(ch) ? `<span class="d">${ch}</span>`
    : /[^\p{L}\p{N}\s]/u.test(ch) ? `<span class="s">${esc(ch)}</span>` : esc(ch))).join("");
}

// NATO alphabet, for reading a password over the phone.
const NATO = { a: "alfa", b: "bravo", c: "charlie", d: "delta", e: "echo", f: "foxtrot", g: "golf", h: "hotel", i: "india", j: "juliett", k: "kilo", l: "lima", m: "mike", n: "november", o: "oscar", p: "papa", q: "quebec", r: "romeo", s: "sierra", t: "tango", u: "uniform", v: "victor", w: "whiskey", x: "x-ray", y: "yankee", z: "zulu" };
const SYM = { "!": "exclamation mark", "#": "hash", "$": "dollar", "%": "percent", "&": "ampersand", "*": "asterisk", "+": "plus", "-": "minus", "=": "equals", "?": "question mark", "@": "at", "^": "caret", "_": "underscore", ".": "dot", " ": "space", "(": "left parenthesis", ")": "right parenthesis", ":": "colon", "/": "slash", ",": "comma", ";": "semicolon", "~": "tilde" };

export function spellHTML(v) {
  return [...v].map((ch) => {
    const lo = ch.toLowerCase();
    let word;
    if (NATO[lo]) word = ch === lo ? t("lower-case {w}", { w: NATO[lo] }) : t("CAPITAL {w}", { w: NATO[lo].toUpperCase() });
    else if (/\d/.test(ch)) word = t("digit {d}", { d: ch });
    else word = t(SYM[ch] || "symbol");
    return `<span><b>${esc(ch === " " ? "␣" : ch)}</b><i>${esc(word)}</i></span>`;
  }).join("");
}

/** Put a secret on the page, or dots in its place. */
export function showSecret(el, secret, masked) {
  el.classList.toggle("multiline", secret.includes("\n") || secret.length > 80);
  el.classList.toggle("masked", masked);
  el.innerHTML = masked ? "•".repeat(Math.min(secret.length, 24)) : colorize(secret);
}

export const canSpell = (secret) => secret.length <= 64 && !secret.includes("\n");

export function formatDate(iso) {
  const lang = document.documentElement.lang || "en";
  return new Date(iso).toLocaleString(lang === "de" ? "de-DE" : "en-GB", {
    weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit",
  });
}
