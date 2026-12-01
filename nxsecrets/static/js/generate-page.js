// Generator page: generators, bulk, spelling, and creating one-time links.
import { $, $$, t, esc, colorize, copyText, spellHTML, postJSON, onInternalNetwork, formatDate } from "./common.js";
import { generators, strength, loadWords } from "./generators.js";
import { createLinks } from "./crypto.js";

const GEN = generators();
const MAX_SECRET_BYTES = 10240;
let current = "password", state = {}, last = "", masked = false, bulkN = 10;

// ── Generator UI ──────────────────────────────────────────────
function renderOpts() {
  const g = GEN[current], box = $("#opts");
  state = {};
  box.innerHTML = "";
  for (const o of g.opts) {
    const f = document.createElement("div");
    f.className = "field";
    if (o.type === "range") {
      state[o.id] = o.val;
      f.innerHTML = `<label for="opt-${o.id}">${esc(o.label)}: <b data-v="${o.id}">${o.val}</b></label>
        <input id="opt-${o.id}" type="range" min="${o.min}" max="${o.max}" value="${o.val}" data-o="${o.id}">`;
    } else if (o.type === "checks") {
      f.innerHTML = `<span>${esc(o.label)}</span><div class="checks">` + o.items.map(([k, l, on]) => {
        state[k] = !!on;
        return `<label><input type="checkbox" data-c="${k}" ${on ? "checked" : ""}> ${esc(l)}</label>`;
      }).join("") + "</div>";
    } else if (o.type === "seg") {
      state[o.id] = o.val;
      f.innerHTML = `<span id="lbl-${o.id}">${esc(o.label)}</span><div class="seg" role="radiogroup" aria-labelledby="lbl-${o.id}">` + o.items.map(([v, l]) =>
        `<button type="button" role="radio" aria-checked="${v === o.val}" data-s="${o.id}" data-val="${esc(v)}" class="${v === o.val ? "on" : ""}">${esc(l)}</button>`).join("") + "</div>";
    } else if (o.type === "select") {
      state[o.id] = o.val;
      f.innerHTML = `<label for="opt-${o.id}">${esc(o.label)}</label><select id="opt-${o.id}" data-o="${o.id}">` + o.items.map(([v, l]) =>
        `<option value="${esc(v)}" ${v === o.val ? "selected" : ""}>${esc(l)}</option>`).join("") + "</select>";
    }
    box.appendChild(f);
  }
}

$("#opts").addEventListener("input", (e) => {
  const el = e.target;
  if (el.dataset.o) {
    state[el.dataset.o] = el.type === "range" ? +el.value : el.value;
    const v = $(`[data-v="${el.dataset.o}"]`);
    if (v) v.textContent = el.value;
  }
  if (el.dataset.c) state[el.dataset.c] = el.checked;
  generate();
});
$("#opts").addEventListener("click", (e) => {
  const b = e.target.closest("[data-s]");
  if (!b) return;
  $$(`[data-s="${b.dataset.s}"]`).forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-checked", x === b); });
  state[b.dataset.s] = b.dataset.val;
  generate();
});

function show() {
  const g = GEN[current], out = $("#out");
  out.classList.toggle("multiline", !!g.multiline);
  out.classList.toggle("masked", masked);
  out.innerHTML = masked ? "•".repeat(Math.min(last.length, 24)) : colorize(last);
}

function generate() {
  const g = GEN[current];
  const r = g.gen(state);
  last = r.value;
  show();
  $("#spell").hidden = true;
  $("#btn-spell").setAttribute("aria-expanded", "false");
  const s = $("#strength");
  s.hidden = !!g.own;
  if (!g.own) {
    const [lvl, label] = strength(r.bits);
    $$(".bars span", s).forEach((b, i) => b.classList.toggle("on", i < lvl));
    $("#strength-label").textContent = label;
    $("#entropy").textContent = t("{n} bits of entropy", { n: Math.round(r.bits) }) + (r.bitsNote ? " " + r.bitsNote : "");
  }
  renderBulk();
}

async function selectGen(name) {
  current = name;
  $("#gen-select").value = name;
  $$("[data-gen]").forEach((b) => {
    b.classList.toggle("on", b.dataset.gen === name);
    b.setAttribute("aria-pressed", b.dataset.gen === name);
  });
  const g = GEN[name];
  $("#gen-title").textContent = g.title;
  $("#gen-desc").textContent = g.desc;
  $("#out-wrap").hidden = !!g.own;
  $("#own-wrap").hidden = !g.own;
  $("#btn-regen").hidden = !!g.own;
  $("#btn-spell").hidden = !!g.own || !!g.multiline;
  $("#bulk-wrap").hidden = !!g.own || !!g.multiline;
  if (g.needsWords) await loadWords();
  renderOpts();
  generate();
}
$$("[data-gen]").forEach((b) => b.addEventListener("click", () => selectGen(b.dataset.gen)));
$("#gen-select").addEventListener("change", (e) => selectGen(e.target.value));

// Bulk
function renderBulk() {
  const g = GEN[current], ul = $("#bulk");
  if (!$("#bulk-wrap").open || g.own || g.multiline) { ul.innerHTML = ""; return; }
  ul.innerHTML = Array.from({ length: bulkN }, (_, i) =>
    `<li><span class="n">${i + 1}</span><code>${esc(g.gen(state).value)}</code><button class="btn sm ghost" type="button" data-copyrow>${esc(t("Copy"))}</button></li>`).join("");
}
$("#bulk-wrap").addEventListener("toggle", renderBulk);
$("#bulk-count").addEventListener("click", (e) => {
  const b = e.target.closest("[data-n]");
  if (!b) return;
  $$("#bulk-count button").forEach((x) => x.classList.toggle("on", x === b));
  bulkN = +b.dataset.n;
  renderBulk();
});
$("#bulk").addEventListener("click", (e) => {
  const b = e.target.closest("[data-copyrow]");
  if (b) copyText(b.parentElement.querySelector("code").textContent, b);
});
$("#bulk-copy").addEventListener("click", (e) => copyText($$("#bulk code").map((c) => c.textContent).join("\n"), e.currentTarget));
$("#bulk-csv").addEventListener("click", () => {
  const rows = $$("#bulk code").map((c, i) => `${i + 1},"${c.textContent.replace(/"/g, '""')}"`);
  const blob = new Blob(["#,value\r\n" + rows.join("\r\n") + "\r\n"], { type: "text/csv" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${current}-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

// Spell out, mask, copy
$("#btn-spell").addEventListener("click", (e) => {
  const s = $("#spell");
  s.hidden = !s.hidden;
  e.currentTarget.setAttribute("aria-expanded", String(!s.hidden));
  if (!s.hidden) s.innerHTML = spellHTML(last);
});
$("#btn-regen").addEventListener("click", generate);
$("#btn-mask").addEventListener("click", (e) => { masked = !masked; e.currentTarget.setAttribute("aria-pressed", masked); show(); });
$("#btn-copy").addEventListener("click", (e) => copyText(secretValue(), e.currentTarget));

const ownText = $("#own-text");
ownText.addEventListener("input", () => {
  const n = new TextEncoder().encode(ownText.value).length;
  const c = $("#own-counter");
  c.textContent = `${n.toLocaleString()} / ${MAX_SECRET_BYTES.toLocaleString()}`;
  c.classList.toggle("over", n > MAX_SECRET_BYTES);
});

function secretValue() {
  return GEN[current].own ? ownText.value : last;
}

// ── Sharing ───────────────────────────────────────────────────
const form = $("#share-form");
const mode = form.dataset.mode;  // "anon" | "user"
$("#btn-link").addEventListener("click", () => form.scrollIntoView({ behavior: "smooth", block: "start" }));

function showError(text) {
  const el = $("#share-error");
  el.textContent = text;
  el.hidden = !text;
}

function setBusy(busy) {
  $$("button[type=submit]", form).forEach((b) => { b.disabled = busy; });
  form.setAttribute("aria-busy", String(busy));
}

function showResult(items, summary, hasPass, shareId) {
  const box = $("#result-links");
  box.innerHTML = items.map((it, i) => `
    <div class="result-link">
      ${it.recipient ? `<div class="to">${esc(it.recipient)}</div>` : ""}
      <div class="linkbox"><code>${esc(it.url)}</code>
        <button class="btn" type="button" data-copylink="${i}">${esc(t("Copy"))}</button></div>
    </div>`).join("");
  box.onclick = (e) => {
    const b = e.target.closest("[data-copylink]");
    if (b) copyText(items[+b.dataset.copylink].url, b);
  };
  $("#result-summary").textContent = summary;
  $("#result-pass-tip").hidden = !hasPass;
  const status = $("#result-status");
  if (status && shareId) status.href = `/links/${shareId}`;
  form.hidden = true;
  const r = $("#result");
  r.hidden = false;
  r.focus();
}

$("#result-again").addEventListener("click", () => {
  $("#result").hidden = true;
  $("#result-links").innerHTML = "";     // forget the links (they contain the keys)
  form.hidden = false;
  form.reset?.();
  if (!GEN[current].own) generate(); else ownText.value = "";
  window.scrollTo({ top: 0, behavior: "smooth" });
});

function payloadOrError(message) {
  const s = secretValue();
  if (!s.trim()) { showError(t("There is nothing to share yet.")); return null; }
  if (new TextEncoder().encode(s).length > MAX_SECRET_BYTES) { showError(t("The secret is larger than 10 KB.")); return null; }
  const p = { v: 1, s, k: current };
  if (message) p.m = message;
  return p;
}

const linkURL = (it) => `${location.origin}/s/${it.id}#${it.k1}`;

if (mode === "anon") {
  let hours = 24;
  $("#anon-hours").addEventListener("click", (e) => {
    const b = e.target.closest("[data-hours]");
    if (!b) return;
    $$("#anon-hours button").forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-checked", x === b); });
    hours = +b.dataset.hours;
  });
  onInternalNetwork().then((ok) => {
    $("#anon-allowed").hidden = ok === false;
    $("#anon-denied").hidden = ok !== false;
  });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const payload = payloadOrError();
    if (!payload) return;
    const passphrase = form.passphrase.value;
    setBusy(true);
    try {
      const [link] = await createLinks(payload, { passphrase });
      const res = await postJSON("/api/anon/secrets", { link: link.body, hours, kind: current });
      showResult([{ url: linkURL(link) }],
        t("Link created. It expires on {date} and can be opened once.", { date: formatDate(res.expires_at) }), !!passphrase);
    } catch (err) {
      showError(err.status === 403 && err.code !== "rate_limited"
        ? t("Creating links without an account works only from the Charité/BIH network and VPN.") : err.message);
    } finally {
      setBusy(false);
    }
  });
} else {
  const PRESETS = {
    initial: { gen: "initial", hours: 72, views: 1, notify_open: true, notify_expire: true, mode: "personal",
      message: t("Your initial password. You will be asked to change it when you first sign in.") },
    team: { gen: "password", hours: 168, views: 1, notify_open: true, notify_expire: true, mode: "personal",
      message: t("Password for our shared account. Please don't pass it on.") },
    service: { gen: "apikey", hours: 24, views: 1, notify_open: true, notify_expire: false, mode: "personal", message: "" },
  };
  $("#preset").addEventListener("change", async (e) => {
    const p = PRESETS[e.target.value];
    if (!p) { $("#preset-note").textContent = ""; return; }
    await selectGen(p.gen);
    form.hours.value = String(p.hours);
    form.views.value = String(p.views);
    form.notify_open.checked = p.notify_open;
    form.notify_expire.checked = p.notify_expire;
    form.querySelector(`input[name=mode][value=${p.mode}]`).checked = true;
    form.message.value = p.message;
    $("#preset-note").textContent = t("Preset applied: {h} · {v} view(s)", { h: form.hours.selectedOptions[0].textContent, v: p.views });
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    const send = e.submitter?.value === "send";
    const recipients = [...new Set(form.recipients.value.split(/[\s,;]+/).map((r) => r.trim().toLowerCase()).filter(Boolean))];
    const bad = recipients.find((r) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(r));
    if (bad) { showError(t("Please check the e-mail address {a}.", { a: bad })); return; }
    if (send && !recipients.length) { showError(t("Enter at least one recipient, or use “Create link only”.")); form.recipients.focus(); return; }
    const payload = payloadOrError(form.message.value.trim());
    if (!payload) return;
    const views = Math.max(1, Math.min(+form.views.value || 1, +form.views.max));
    const shareMode = recipients.length > 1 ? form.querySelector("input[name=mode]:checked").value : "single";
    const personal = shareMode === "personal";
    const passphrase = form.passphrase.value;
    setBusy(true);
    try {
      const links = await createLinks(payload, { passphrase, count: personal ? recipients.length : 1 });
      const body = {
        links: links.map((lk, i) => {
          const recipient = personal ? recipients[i] : (recipients.length === 1 ? recipients[0] : null);
          return { ...lk.body, recipient, k1: send && recipient ? lk.k1 : null };
        }),
        shared_recipients: shareMode === "shared" && send ? recipients : [],
        shared_k1: shareMode === "shared" && send ? links[0].k1 : null,
        hours: +form.hours.value, max_views: views, mode: personal ? "personal" : shareMode,
        label: form.label.value.trim() || null, kind: current,
        notify_open: form.notify_open.checked, notify_expire: form.notify_expire.checked,
        copy_to_me: send && form.copy_to_me.checked,
      };
      const res = await postJSON("/api/secrets", body);
      const items = links.map((lk, i) => ({ url: linkURL(lk), recipient: personal ? recipients[i] : (recipients.length ? recipients.join(", ") : null) }));
      const when = formatDate(res.expires_at);
      const summary = res.mailed
        ? t("Link created and sent to {n} recipient(s). Expires on {date}.", { n: recipients.length, date: when })
        : t("Link created. It expires on {date}.", { date: when });
      showResult(items, summary, !!passphrase, res.share_id);
    } catch (err) {
      if (err.status === 401) { location.href = "/login?next=/"; return; }
      showError(err.message);
    } finally {
      setBusy(false);
    }
  });
}

selectGen("password");
