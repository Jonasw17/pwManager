// Shared extension logic: settings, API calls, unlock/lock, site matching, filling.
// The decrypted vault lives only in chrome.storage.session (in memory, cleared when Chrome closes,
// not readable by content scripts). Nothing secret goes to chrome.storage.local.
import * as C from "./crypto.js";

export const DEFAULTS = { vaultUrl: "", autolockMinutes: 30, clipboardSeconds: 30, lastUsername: "" };

export async function getSettings() {
  return { ...DEFAULTS, ...(await chrome.storage.local.get(Object.keys(DEFAULTS))) };
}
export const saveSettings = (s) => chrome.storage.local.set(s);

export async function hasPermission(vaultUrl) {
  if (!vaultUrl) return false;
  return chrome.permissions.contains({ origins: [`${new URL(vaultUrl).origin}/*`] });
}

export class VaultError extends Error {
  constructor(code, message, data) { super(message); this.code = code; this.data = data; }
}

async function api(method, path, body) {
  const { vaultUrl } = await getSettings();
  let res;
  try {
    res = await fetch(`${new URL(vaultUrl).origin}/api${path}`, {
      method, credentials: "include", redirect: "manual", cache: "no-store",
      headers: { "Content-Type": "application/json", "X-Requested-With": "pwmanager" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new VaultError("network", "Can't reach your vault. Are you online?");
  }
  // Cloudflare Access (or another login proxy) answers with a redirect or an HTML page.
  if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)
      || !(res.headers.get("content-type") || "").includes("json")) {
    throw new VaultError("gateway", "Sign in to Cloudflare first: open your vault in a tab, then try again.");
  }
  const data = await res.json();
  if (!res.ok) {
    let msg = data?.detail ?? `Request failed (${res.status})`;
    if (Array.isArray(msg)) msg = msg.map((d) => d.msg).join("; ");
    throw new VaultError(res.status === 401 ? "auth" : "http", msg, data);
  }
  return data;
}

// ----------------------------------------------------------------------------- session state
export const getState = () => chrome.storage.session.get(null);
export const isUnlocked = async () => !!(await chrome.storage.session.get("rawKey")).rawKey;
export const lock = () => chrome.storage.session.clear();
export const touch = () => chrome.storage.session.set({ lastUse: Date.now() });

async function vaultKey() {
  const { rawKey } = await chrome.storage.session.get("rawKey");
  if (!rawKey) throw new VaultError("locked", "Vault is locked");
  return crypto.subtle.importKey("raw", C.b64decode(rawKey), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

/**
 * Unlock with the master password. Uses the existing vault session if there is one,
 * otherwise logs in (username + master password [+ 2FA code]).
 */
export async function unlock({ username, password, totp }) {
  let me = null;
  try { me = await api("GET", "/me"); } catch (e) { if (e.code !== "auth") throw e; }
  username = (username || "").trim().toLowerCase();
  if (me && username && me.username !== username) me = null; // different account requested
  let keys;
  if (me) {
    keys = await C.deriveKeys(password, me.kdf_salt, me.kdf_iterations);
  } else {
    if (!username) throw new VaultError("input", "Enter your username");
    const pre = await api("POST", "/prelogin", { username });
    keys = await C.deriveKeys(password, pre.kdf_salt, pre.kdf_iterations);
    me = await api("POST", "/login", { username, auth_hash: keys.authHash, totp_code: totp || null });
  }
  let raw;
  try { ({ raw } = await C.unwrapVaultKey(keys.encKey, me.protected_key)); }
  catch { throw new VaultError("input", "Wrong master password"); }
  await chrome.storage.session.set({ rawKey: C.b64encode(raw), username: me.username, lastUse: Date.now() });
  raw.fill(0);
  await saveSettings({ lastUsername: me.username });
  await sync();
}

/** Re-download and decrypt the vault. Keeps the cached copy if the server can't be reached. */
export async function sync() {
  const key = await vaultKey();
  const { items } = await api("GET", "/items");
  const out = [];
  for (const it of items) {
    try {
      const d = await C.decryptJSON(key, it.data);
      out.push({ id: it.id, name: d.name || "", username: d.username || "", password: d.password || "",
        url: d.url || "", totp: d.totp || "", favorite: !!d.favorite, hidden: !!d.hidden, folder: d.folder || "" });
    } catch { /* skip undecryptable items */ }
  }
  await chrome.storage.session.set({ items: out, syncedAt: Date.now() });
  return out;
}

export async function items() {
  return (await chrome.storage.session.get("items")).items || [];
}

// ----------------------------------------------------------------------------- matching
export function hostOf(url) {
  if (!url) return "";
  try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`).hostname.toLowerCase().replace(/^www\./, ""); }
  catch { return ""; }
}

/** Logins whose website is this page's host or a parent domain of it (login.github.com -> github.com). */
export function matchesFor(list, pageUrl) {
  let page;
  try { page = new URL(pageUrl); } catch { return []; }
  if (!["https:", "http:"].includes(page.protocol)) return [];
  const host = page.hostname.toLowerCase().replace(/^www\./, "");
  return list.filter((it) => {
    const h = hostOf(it.url);
    return h && (host === h || host.endsWith(`.${h}`));
  }).sort((a, b) => (b.favorite - a.favorite) || a.name.localeCompare(b.name));
}

// ----------------------------------------------------------------------------- filling
/** Runs inside the page. Fills only visible fields, and the password only into a password field. */
function fillPage(username, password, expectedOrigin) {
  if (location.origin !== expectedOrigin) return { ok: false, reason: "The page changed. Try again." };
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 4 && r.height > 4 && s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0"
      && !el.disabled && !el.readOnly;
  };
  const setValue = (el, v) => {
    el.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = Array.from(document.querySelectorAll("input")).filter(visible);
  const pw = inputs.find((i) => i.type === "password");
  const userish = inputs.filter((i) => ["text", "email", "tel"].includes(i.type) || i.autocomplete === "username");
  const hint = (i) => `${i.name} ${i.id} ${i.autocomplete} ${i.placeholder} ${i.getAttribute("aria-label") || ""}`;
  let user = null;
  if (pw) {
    const before = userish.filter((i) => i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
    user = before.filter((i) => pw.form && i.form === pw.form).pop() || before.pop() || null;
  } else {
    // Username-first flows (Google, Microsoft, ...): the password field comes on the next screen.
    user = userish.find((i) => /user|mail|login|account|identifier/i.test(hint(i))) || userish[0] || null;
  }
  const filled = [];
  if (user && username) { setValue(user, username); filled.push("username"); }
  if (pw && password) { setValue(pw, password); filled.push("password"); }
  (pw || user)?.focus();
  return filled.length ? { ok: true, filled } : { ok: false, reason: "No login form found on this page." };
}

export async function fill(tabId, item) {
  const tab = await chrome.tabs.get(tabId);
  if (!matchesFor([item], tab.url).length) throw new VaultError("input", "This login doesn't belong to this site.");
  const page = new URL(tab.url);
  if (page.protocol === "http:" && !/^http:\/\//i.test(item.url)) {
    throw new VaultError("input", "This page isn't using HTTPS, so it won't be filled.");
  }
  const [res] = await chrome.scripting.executeScript({
    target: { tabId }, func: fillPage, args: [item.username, item.password, page.origin],
  });
  await touch();
  if (!res?.result?.ok) throw new VaultError("input", res?.result?.reason || "Couldn't fill this page.");
  return res.result;
}

export const totpCode = C.totpCode;
