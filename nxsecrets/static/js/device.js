// This browser's key for the Incoming page. Every signed-in page makes sure there is one and that the server knows
// its public half, so secrets sent from now on can be opened here. The private half is not extractable and stays
// in this browser's storage (IndexedDB), one per account.
import { ApiError, postJSON } from "./common.js";
import { newDevice } from "./crypto.js";

const meta = (name) => document.querySelector(`meta[name="${name}"]`)?.content || "";
const done = (req) => new Promise((resolve, reject) => {
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
  req.onblocked = () => reject(new Error("storage blocked"));
});

async function withStore(work) {
  const opening = indexedDB.open("secrets", 1);
  opening.onupgradeneeded = () => opening.result.createObjectStore("devices");
  const db = await done(opening);
  try {
    return await work(db.transaction("devices", "readwrite").objectStore("devices"));
  } finally {
    db.close();
  }
}

async function ownDevice(slot, replace = null) {
  const found = await withStore((s) => done(s.get(slot)));
  if (found && found.id !== replace) return found;
  const fresh = await newDevice();
  return withStore(async (s) => {
    const other = await done(s.get(slot));     // another tab may have been faster
    if (other && other.id !== replace) return other;
    await done(s.put(fresh, slot));
    return fresh;
  });
}

async function setUp() {
  const slot = meta("key-slot");
  if (!slot) return null;
  let device = await ownDevice(slot);
  if (device.id === meta("device")) return device;
  try {
    await postJSON("/api/device", { id: device.id, key: device.key });
  } catch (err) {
    if (err.status !== 409) throw err;
    device = await ownDevice(slot, device.id);
    await postJSON("/api/device", { id: device.id, key: device.key });
  }
  return device;
}

let ready = null;

/**
 * This browser's device { id, key, privateKey }, or null where there can't be one (e.g. blocked storage).
 * Rejects when the server couldn't be told about it; the next call tries again.
 */
export function thisDevice() {
  ready ??= setUp().catch((err) => {
    if (err instanceof ApiError) { ready = null; throw err; }
    console.warn("This browser can't be set up for Incoming:", err);
    return null;
  });
  return ready;
}
