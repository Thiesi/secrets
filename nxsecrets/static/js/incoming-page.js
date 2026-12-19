// Incoming page: asks the server what is waiting, and opens secrets with this browser's key instead of the mail.
// Nothing is revealed without a click.
import { $, t, showAddress, showSecret, canSpell, copyText, spellHTML, postJSON, formatDate } from "./common.js";
import { b64u, unb64u, probeFor, openerFor, unwrapKey } from "./crypto.js";
import { thisDevice } from "./device.js";

const FAST = 5_000, SLOW = 30_000;        // every few seconds while someone is looking, ...
const ATTENTION = 15 * 60_000;            // ... up to this long after the last sign of them
const TITLE = document.title;

let device, lastSign = Date.now(), timer = 0, asking = false, stopped = false, first = true;
const cards = new Map();                  // link id -> card
const finished = new Set();               // used up here; an answer still on its way may name them once more

// ── One secret ────────────────────────────────────────────────
// state: waiting (listed) -> busy (revealing) -> open (on screen), or gone (ended elsewhere while we watched)
function makeCard(item) {
  const el = $("#item").content.firstElementChild.cloneNode(true);
  const x = (name) => $(`[data-x="${name}"]`, el);
  const card = { el, item, state: "waiting", update, gone };
  let secret = "", masked = false;

  x("initials").textContent = item.sender.name.split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  x("name").textContent = item.sender.name;
  x("email").textContent = showAddress(item.sender.email);
  x("pass-field").hidden = !item.salt;

  function update(next) {
    card.item = item = next;
    const views = item.views_left === 1 ? t("1 view left") : t("{n} views left", { n: item.views_left });
    x("facts").textContent = `${t("Sent")} ${formatDate(item.sent_at)} · ${t("Expires")} ${formatDate(item.expires_at)} · ${views}`;
    const usable = !!(item.key && device);
    x("form").hidden = !usable;
    x("mail-only").hidden = usable || !device;      // without a device, one notice at the top says it for all
  }

  function say(text) {
    x("error").textContent = text;
    x("error").hidden = !text;
  }

  function gone(text) {
    card.state = "gone";
    for (const part of ["form", "mail-only", "revealed", "facts", "lamp"]) x(part).hidden = true;
    x("gone-text").textContent = text;
    x("gone").hidden = false;
    count();
  }

  function remove() {
    secret = "";
    cards.delete(item.id);
    el.remove();
    count();
  }

  x("form").addEventListener("submit", async (e) => {
    e.preventDefault();
    say("");
    const form = e.currentTarget, button = $("button[type=submit]", form);
    const passphrase = form.passphrase.value;
    if (item.salt && !passphrase) { say(t("Please enter the passphrase.")); form.passphrase.focus(); return; }
    button.disabled = true;
    card.state = "busy";
    try {
      let k1;
      try {
        k1 = await unwrapKey(item.key, item.id, device);
      } catch {
        item = { ...item, key: null };
        throw new Error(t("This browser can't open the secret. Please open it from the mail."));
      }
      const opener = await openerFor(k1, passphrase, item.salt, item.kdf_iter);
      const res = await postJSON(`/api/s/${item.id}/reveal`, { probe: b64u(await probeFor(unb64u(k1))), auth: opener.auth });
      if (res.last) finished.add(item.id);
      const payload = await opener.decrypt(res.ciphertext, res.iv);
      form.reset();
      open(payload, res);
    } catch (err) {
      card.state = "waiting";
      if (err.status === 410) gone(err.message);
      else {
        say(err.message || t("The secret could not be decrypted."));
        if (err.code === "wrong_passphrase") form.passphrase.select();
      }
    } finally {
      button.disabled = false;
    }
  });

  function open(payload, res) {
    card.state = "open";
    card.last = res.last;
    item = { ...item, views_left: res.views_left };
    secret = String(payload.s ?? "");
    masked = false;
    x("mask").setAttribute("aria-pressed", "false");
    showSecret(x("secret"), secret, masked);
    x("message").hidden = !payload.m;
    x("message-text").textContent = payload.m || "";
    x("spell").hidden = !canSpell(secret);
    x("spelled").hidden = true;
    x("spell").setAttribute("aria-expanded", "false");
    x("change").hidden = payload.k !== "initial";
    x("after").textContent = (res.last
      ? t("This was the last view. The secret has been deleted from the server. If you close this page it is gone, so store it now.")
      : t("This link can be opened {n} more time(s).", { n: res.views_left })) + " " + t("The sender may be notified that you opened it.");
    for (const part of ["form", "facts", "lamp"]) x(part).hidden = true;
    x("revealed").hidden = false;
    x("revealed").focus();
    count();
  }

  x("copy").addEventListener("click", (e) => copyText(secret, e.currentTarget));
  x("mask").addEventListener("click", (e) => {
    masked = !masked;
    e.currentTarget.setAttribute("aria-pressed", String(masked));
    showSecret(x("secret"), secret, masked);
  });
  x("spell").addEventListener("click", (e) => {
    const box = x("spelled");
    box.hidden = !box.hidden;
    e.currentTarget.setAttribute("aria-expanded", String(!box.hidden));
    if (!box.hidden) box.innerHTML = spellHTML(secret);
  });
  x("dismiss").addEventListener("click", remove);
  x("done").addEventListener("click", () => {
    if (card.last) { remove(); return; }
    secret = "";
    for (const part of ["secret", "spelled", "message-text"]) x(part).textContent = "";
    x("revealed").hidden = true;
    for (const part of ["facts", "lamp"]) x(part).hidden = false;
    card.state = "waiting";
    update(item);
    count();
  });

  update(item);
  return card;
}

// ── The list ──────────────────────────────────────────────────
function count() {
  const n = [...cards.values()].filter((c) => c.state === "waiting" || c.state === "busy").length;
  document.title = n ? `(${n}) ${TITLE}` : TITLE;
  $("#empty").hidden = cards.size > 0 || first;
}

function show(items) {
  const listed = new Set(items.map((i) => i.id));
  const fresh = [];
  for (const item of [...items].reverse()) {       // the server's newest comes first; so does ours
    const card = cards.get(item.id);
    if (card?.state === "waiting") card.update(item);
    if (card || finished.has(item.id)) continue;
    const made = makeCard(item);
    cards.set(item.id, made);
    $("#items").prepend(made.el);
    fresh.push(item);
  }
  for (const [id, card] of cards) {
    if (card.state === "waiting" && !listed.has(id)) {
      card.gone(t("This secret is no longer available: it was opened somewhere else, revoked by the sender, or has expired. If it was opened and that wasn't you, tell the sender right away."));
    }
  }
  if (!first && fresh.length) $("#news").textContent = t("New secret from {name}", { name: fresh.at(-1).sender.name });
  first = false;
  count();
}

// ── Asking ────────────────────────────────────────────────────
function status(text, ok) {
  $("#watch-text").textContent = text;
  $("#watch").classList.toggle("off", !ok);
}

function signedOut() {
  stopped = true;
  clearTimeout(timer);
  $("#signed-out").hidden = false;
  $("#watch").hidden = true;
  $("#empty").hidden = true;
}

function next() {
  clearTimeout(timer);
  const watched = document.visibilityState === "visible" && Date.now() - lastSign < ATTENTION;
  if (!stopped) timer = setTimeout(ask, watched ? FAST : SLOW);
}

async function ask() {
  if (asking || stopped) return;
  asking = true;
  try {
    if (device === undefined) {
      device = await thisDevice();
      $("#no-device").hidden = !!device;
    }
    const { items } = await postJSON("/api/incoming", {});
    show(items);
    status(t("Checking for new secrets every few seconds."), true);
  } catch (err) {
    if (err.status === 401) { signedOut(); return; }
    status(err.status ? t("Checking didn't work, trying again.") : t("No connection, trying again."), false);
  } finally {
    asking = false;
    next();
  }
}

function someoneIsHere() {
  const away = Date.now() - lastSign > ATTENTION;
  lastSign = Date.now();
  if (away) ask();
}
for (const kind of ["pointermove", "pointerdown", "keydown", "scroll"]) addEventListener(kind, someoneIsHere, { passive: true });
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "visible") return;
  lastSign = Date.now();
  ask();
});

ask();
