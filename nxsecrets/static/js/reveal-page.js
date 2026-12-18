// Recipient page. Loading it reveals nothing; "Reveal" fetches and decrypts the secret here.
import { $, t, showAddress, colorize, copyText, spellHTML, postJSON, formatDate } from "./common.js";
import { b64u, unb64u, probeFor, openerFor } from "./crypto.js";

const id = location.pathname.split("/").pop();
const k1 = location.hash.slice(1);
let info = null, probe = null, secret = "", masked = false;

function show(state) {
  for (const s of ["loading", "ready", "revealed", "gone"]) $(`#state-${s}`).hidden = s !== state;
}

// reload: worth offering when trying again can help (network, rate limit, expired page token), not for
// a secret that is gone for good (410) or a link that is incomplete.
function gone(title, text, hint = true, reload = false) {
  $("#gone-title").textContent = title;
  $("#gone-text").textContent = text;
  $("#gone-hint").hidden = !hint;
  $("#btn-reload").hidden = !reload;
  show("gone");
}

$("#btn-reload").addEventListener("click", () => location.reload());

// Language switch without losing the key in the fragment: set the cookie, reload in place.
document.querySelectorAll("[data-lang]").forEach((a) => a.addEventListener("click", (e) => {
  e.preventDefault();
  document.cookie = `lang=${a.dataset.lang}; path=/; max-age=31536000; samesite=lax${location.protocol === "https:" ? "; secure" : ""}`;
  location.reload();
}));

async function start() {
  if (!/^[A-Za-z0-9_-]{22}$/.test(id) || !/^[A-Za-z0-9_-]{43}$/.test(k1)) {
    gone(t("This link is incomplete"), t("Part of the link is missing. Please copy the whole link from your message, including everything after the # sign."), false);
    return;
  }
  try {
    probe = b64u(await probeFor(unb64u(k1)));
    info = await postJSON(`/api/s/${id}/info`, { probe });
  } catch (err) {
    if (err.status === 404) gone(t("This link doesn't exist"), err.message, false, true);
    else if (err.status === 410) gone(t("This secret is no longer available"), err.message, err.code === "consumed");
    else gone(t("Something went wrong"), err.message, false, true);
    return;
  }
  if (info.sender) {
    $("#sender").hidden = false;
    $("#sender-text").textContent = `${info.sender.name} · ${showAddress(info.sender.email)}`;
    $("#sender-initials").textContent = info.sender.name.split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
  }
  $("#views-left").innerHTML = "";
  $("#views-left").append(t("Can be opened"), " ");
  const b = document.createElement("b");
  b.textContent = info.views_left === 1 ? t("1 more time") : t("{n} more times", { n: info.views_left });
  $("#views-left").append(b);
  $("#expires").textContent = formatDate(info.expires_at);
  $("#pass-field").hidden = !info.passphrase;
  show("ready");
  if (info.passphrase) $("#reveal-form").passphrase.focus();
}

$("#reveal-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const err = $("#reveal-error");
  err.hidden = true;
  const passphrase = form.passphrase.value;
  if (info.passphrase && !passphrase) {
    err.textContent = t("Please enter the passphrase.");
    err.hidden = false;
    return;
  }
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const opener = await openerFor(k1, passphrase, info.salt, info.kdf_iter);
    const res = await postJSON(`/api/s/${id}/reveal`, { probe, auth: opener.auth });
    const payload = await opener.decrypt(res.ciphertext, res.iv);
    secret = String(payload.s ?? "");
    revealed(payload, res);
  } catch (ex) {
    if (ex.status === 403 && ex.code === "wrong_passphrase") {
      err.textContent = ex.message;
      err.hidden = false;
      form.passphrase.select();
    } else if (ex.status === 410) {
      gone(t("This secret is no longer available"), ex.message, ex.code !== "destroyed");
    } else {
      err.textContent = ex.message || t("The secret could not be decrypted.");
      err.hidden = false;
    }
  } finally {
    button.disabled = false;
  }
});

function render() {
  const el = $("#secret");
  el.classList.toggle("multiline", secret.includes("\n") || secret.length > 80);
  el.classList.toggle("masked", masked);
  el.innerHTML = masked ? "•".repeat(Math.min(secret.length, 24)) : colorize(secret);
}

function revealed(payload, res) {
  // The key has done its job: take it out of the address bar and the browser history.
  history.replaceState(null, "", location.pathname);
  render();
  if (payload.m) {
    $("#message").hidden = false;
    $("#message-from").textContent = info.sender ? t("Message from {name}", { name: info.sender.name }) : t("Message from the sender");
    $("#message-text").textContent = payload.m;
  }
  $("#btn-spell").hidden = secret.length > 64 || secret.includes("\n");
  $("#btn-change").hidden = payload.k !== "initial";
  let text = res.last
    ? t("This was the last view. The secret has been deleted from the server. If you close this page it is gone, so store it now.")
    : t("This link can be opened {n} more time(s).", { n: res.views_left });
  if (info.sender) text += " " + t("The sender may be notified that you opened it.");
  $("#after-text").textContent = text;
  show("revealed");
  $("#state-revealed").focus();
}

$("#btn-copy").addEventListener("click", (e) => copyText(secret, e.currentTarget));
$("#btn-mask").addEventListener("click", (e) => { masked = !masked; e.currentTarget.setAttribute("aria-pressed", masked); render(); });
$("#btn-spell").addEventListener("click", (e) => {
  const s = $("#spell");
  s.hidden = !s.hidden;
  e.currentTarget.setAttribute("aria-expanded", String(!s.hidden));
  if (!s.hidden) s.innerHTML = spellHTML(secret);
});

start();
