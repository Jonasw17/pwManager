// Asset version: bump the ?v= in index.html and below whenever static files change, so caches (browser, Cloudflare) fetch them fresh.
import * as C from "./crypto.js?v=2";
import {
  $, $$, h, generatePassword, strength, csvToItems, toCSV, download, readFile,
  hostOf, safeHref, timeAgo, avatarColor,
} from "./util.js?v=2";

// ============================================================================ state
const state = {
  config: { registration_open: false, default_kdf_iterations: 600000 },
  me: null,          // account info from the server (no secrets)
  vaultKey: null,    // CryptoKey, only while unlocked
  items: new Map(),  // id -> {id, revision, created_at, updated_at, data: {...decrypted}}
  filter: "all",
  search: "",
  selected: null,
  audit: null,       // cached breach results: Map password -> count
  showHidden: false, // reveal items marked "hidden"; never persisted, reset on lock
};

const PREF_DEFAULTS = { autolock: 15, clipboard: 30, theme: "auto", gen: { length: 20, lower: true, upper: true, digits: true, symbols: true, ambiguous: false } };
const prefs = loadPrefs();

function loadPrefs() {
  try { return { ...PREF_DEFAULTS, ...JSON.parse(localStorage.getItem("pwm-prefs") || "{}") }; }
  catch { return { ...PREF_DEFAULTS }; }
}
function savePrefs() {
  try { localStorage.setItem("pwm-prefs", JSON.stringify(prefs)); } catch { /* private mode */ }
}

// ============================================================================ api
class ApiError extends Error {
  constructor(message, status, data) { super(message); this.status = status; this.data = data; }
}

async function api(method, path, body) {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Requested-With": "pwmanager" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    let msg = data?.detail ?? res.statusText;
    if (Array.isArray(msg)) msg = msg.map((d) => d.msg?.replace(/^Value error, /, "")).join("; ");
    const err = new ApiError(msg || `Request failed (${res.status})`, res.status, data);
    if (res.status === 401 && state.vaultKey && !["/login", "/me"].includes(path)) {
      lock(true);
      showAuth("Your session expired. Please log in again.");
    }
    throw err;
  }
  return data;
}

// ============================================================================ ui helpers
let toastTimer;
function toast(msg, isError = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.toggle("error", isError);
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), isError ? 4500 : 2200);
}

async function busy(text, fn) {
  $("#busy-text").textContent = text;
  $("#busy").hidden = false;
  try { return await fn(); } finally { $("#busy").hidden = true; }
}

function setError(form, msg) { const e = $(".error", form); if (e) e.textContent = msg || ""; }

function bindMeter(input, meter) {
  const update = () => { meter.dataset.score = input.value ? strength(input.value).score : ""; meter.title = input.value ? strength(input.value).label : ""; };
  input.addEventListener("input", update);
  return update;
}

let clipTimer;
async function copy(text, label = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${label} copied${prefs.clipboard ? ` · clears in ${prefs.clipboard}s` : ""}`);
    clearTimeout(clipTimer);
    if (prefs.clipboard > 0) clipTimer = setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), prefs.clipboard * 1000);
  } catch {
    toast("Clipboard is not available", true);
  }
}

function promptPassword(title, text = "", { type = "password", okLabel = "OK" } = {}) {
  const dlg = $("#dlg-prompt");
  $("#prompt-title").textContent = title;
  $("#prompt-text").textContent = text;
  $("#prompt-ok").textContent = okLabel;
  const input = $("#prompt-input");
  input.type = type;
  input.value = "";
  dlg.returnValue = "";
  dlg.showModal();
  input.focus();
  return new Promise((resolve) => {
    dlg.addEventListener("close", () => resolve(dlg.returnValue === "ok" ? input.value : null), { once: true });
  });
}

function applyTheme() {
  if (prefs.theme === "auto") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = prefs.theme;
}

function showView(id) {
  for (const v of ["#view-auth", "#view-unlock", "#view-vault"]) $(v).hidden = v !== id;
}

// ============================================================================ auth
function showAuth(message = "") {
  showView("#view-auth");
  $("#tab-register").hidden = !state.config.registration_open;
  $("#registration-closed").hidden = state.config.registration_open;
  switchAuthTab(state.config.registration_open && !localStorage.getItem("pwm-has-account") ? "register" : "login");
  setError($("#form-login"), message);
  $("#form-login [name=username]").focus();
}

function switchAuthTab(tab) {
  for (const b of $$("[data-auth-tab]")) b.classList.toggle("active", b.dataset.authTab === tab);
  $("#form-login").hidden = tab !== "login";
  $("#form-register").hidden = tab !== "register";
}

function showUnlock() {
  showView("#view-unlock");
  $("#unlock-user").textContent = state.me.username;
  const f = $("#form-unlock");
  f.reset();
  f.username.value = state.me.username;
  setError(f, "");
  f.password.focus();
}

async function onLogin(e) {
  e.preventDefault();
  const f = e.currentTarget;
  setError(f, "");
  const username = f.username.value.trim().toLowerCase();
  const password = f.password.value;
  try {
    await busy("Deriving keys…", async () => {
      const pre = await api("POST", "/prelogin", { username });
      const { encKey, authHash } = await C.deriveKeys(password, pre.kdf_salt, pre.kdf_iterations);
      let me;
      try {
        me = await api("POST", "/login", { username, auth_hash: authHash, totp_code: f.totp.value.trim() || null });
      } catch (err) {
        if (err.data?.totp_required) {
          const wasShown = !$("#login-totp").hidden;
          $("#login-totp").hidden = false;
          f.totp.value = "";
          f.totp.focus();
          if (!wasShown) { setError(f, "Enter the code from your authenticator app"); return; }
        }
        throw err;
      }
      state.me = me;
      await openVault(encKey);
      $("#login-totp").hidden = true;
      f.reset();
    });
  } catch (err) {
    setError(f, err.message);
  }
}

async function onRegister(e) {
  e.preventDefault();
  const f = e.currentTarget;
  setError(f, "");
  const username = f.username.value.trim().toLowerCase();
  const password = f.password.value;
  if (password !== f.password2.value) return setError(f, "The passwords don't match");
  if (password.length < 10) return setError(f, "Use at least 10 characters");
  if (strength(password).score < 2) return setError(f, "That master password is too weak. Try a longer passphrase.");
  try {
    await busy("Creating your vault…", async () => {
      const salt = C.b64encode(C.randomBytes(16));
      const iterations = state.config.default_kdf_iterations;
      const { encKey, authHash } = await C.deriveKeys(password, salt, iterations);
      const { protectedKey } = await C.createVaultKey(encKey);
      state.me = await api("POST", "/register", {
        username, auth_hash: authHash, kdf_salt: salt, kdf_iterations: iterations, protected_key: protectedKey,
      });
      await openVault(encKey);
      f.reset();
    });
    toast("Vault created. Welcome!");
  } catch (err) {
    setError(f, err.message);
  }
}

async function onUnlock(e) {
  e.preventDefault();
  const f = e.currentTarget;
  setError(f, "");
  try {
    await busy("Unlocking…", async () => {
      const { encKey } = await C.deriveKeys(f.password.value, state.me.kdf_salt, state.me.kdf_iterations);
      try { await C.unwrapVaultKey(encKey, state.me.protected_key); }
      catch { throw new Error("Wrong master password"); }
      await openVault(encKey);
    });
    f.reset();
  } catch (err) {
    if (err.status === 401) return;
    setError(f, err.message);
  }
}

async function openVault(encKey) {
  const { key, raw } = await C.unwrapVaultKey(encKey, state.me.protected_key);
  raw.fill(0);
  state.vaultKey = key;
  try { localStorage.setItem("pwm-has-account", "1"); } catch { /* ignore */ }
  await loadItems();
  showView("#view-vault");
  renderAll();
  startTimers();
}

async function loadItems() {
  const { items } = await api("GET", "/items");
  state.items.clear();
  let failed = 0;
  await Promise.all(items.map(async (it) => {
    try { state.items.set(it.id, { ...it, data: await C.decryptJSON(state.vaultKey, it.data) }); }
    catch { failed++; }
  }));
  if (failed) toast(`${failed} item(s) could not be decrypted`, true);
}

function lock(silent = false) {
  state.vaultKey = null;
  state.items.clear();
  state.selected = null;
  state.audit = null;
  state.showHidden = false;
  stopTimers();
  $("#item-list").replaceChildren();
  $("#detail").replaceChildren();
  for (const d of $$("dialog[open]")) d.close();
  if (!silent && state.me) showUnlock();
}

async function logout() {
  lock(true);
  try { await api("POST", "/logout"); } catch { /* ignore */ }
  state.me = null;
  showAuth();
}

// ============================================================================ timers (auto-lock, TOTP, keep-alive)
let lastActivity = Date.now();
let tickTimer = null;
let lastPing = Date.now();

function startTimers() {
  stopTimers();
  lastActivity = Date.now();
  tickTimer = setInterval(tick, 1000);
}
function stopTimers() { clearInterval(tickTimer); tickTimer = null; }

function tick() {
  if (!state.vaultKey) return;
  const idleMin = (Date.now() - lastActivity) / 60000;
  if (prefs.autolock > 0 && idleMin >= prefs.autolock) { lock(); toast("Vault locked due to inactivity"); return; }
  // Keep the server session alive while the user is active.
  if (Date.now() - lastPing > 5 * 60000 && idleMin < 5) {
    lastPing = Date.now();
    api("GET", "/me").catch((err) => { if (err.status === 401) { lock(true); showAuth("Your session expired. Please log in again."); } });
  }
  updateTotps();
}

for (const ev of ["pointerdown", "keydown", "mousemove", "touchstart", "scroll"]) {
  window.addEventListener(ev, () => { lastActivity = Date.now(); }, { passive: true, capture: true });
}

async function updateTotps() {
  for (const el of $$("[data-totp-id]")) {
    const item = state.items.get(el.dataset.totpId);
    if (!item?.data.totp) continue;
    try {
      const t = await C.totpCode(item.data.totp);
      const code = $(".code", el);
      const formatted = t.code.length === 6 ? `${t.code.slice(0, 3)} ${t.code.slice(3)}` : t.code;
      if (code && code.textContent !== formatted) code.textContent = formatted;
      const ring = $(".ring", el);
      if (ring) {
        const fg = $(".fg", ring);
        const circ = 2 * Math.PI * 10;
        fg.setAttribute("stroke-dasharray", circ.toFixed(2));
        fg.setAttribute("stroke-dashoffset", (circ * (1 - t.remaining / t.period)).toFixed(2));
        ring.classList.toggle("low", t.remaining <= 5);
      }
    } catch { /* invalid secret */ }
  }
}

function totpWidget(item, big = false) {
  const svgNS = "http://www.w3.org/2000/svg";
  const ring = document.createElementNS(svgNS, "svg");
  ring.setAttribute("viewBox", "0 0 26 26");
  ring.setAttribute("class", "ring");
  for (const cls of ["bg", "fg"]) {
    const c = document.createElementNS(svgNS, "circle");
    c.setAttribute("cx", "13"); c.setAttribute("cy", "13"); c.setAttribute("r", "10"); c.setAttribute("class", cls);
    ring.append(c);
  }
  return h("span", { class: "row", dataset: { totpId: item.id } },
    h("span", { class: `code ${big ? "totp-code" : "totp-inline"}` }, "··· ···"), ring);
}

// ============================================================================ vault rendering
/** Items that may be on screen right now: hidden ones only while "Show hidden" is on. */
const visibleItems = () => Array.from(state.items.values()).filter((i) => state.showHidden || !i.data.hidden);
const sortedItems = (items = visibleItems()) => items.sort((a, b) =>
  (b.data.favorite ? 1 : 0) - (a.data.favorite ? 1 : 0) || (a.data.name || "").localeCompare(b.data.name || "", undefined, { sensitivity: "base" }));

function matches(item) {
  const d = item.data;
  const f = state.filter;
  if (f === "favorites" && !d.favorite) return false;
  if (f === "totp" && !d.totp) return false;
  if (f.startsWith("folder:") && (d.folder || "") !== f.slice(7)) return false;
  if (!state.search) return true;
  const q = state.search.toLowerCase();
  return [d.name, d.username, d.url, d.notes, d.folder].some((v) => (v || "").toLowerCase().includes(q));
}

function renderAll() {
  renderSidebar();
  renderList();
  renderDetail();
}

function renderSidebar() {
  const items = visibleItems();
  $("#count-all").textContent = items.length;
  $("#count-fav").textContent = items.filter((i) => i.data.favorite).length || "";
  $("#count-totp").textContent = items.filter((i) => i.data.totp).length || "";
  const issues = computeAudit().issueCount;
  $("#count-audit").textContent = issues || "";
  const folders = [...new Set(items.map((i) => i.data.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  $("#folder-list").replaceChildren(...folders.map((name) =>
    h("button", { class: "nav-item", dataset: { filter: `folder:${name}` } },
      h("span", {}, `📁 ${name}`), h("span", { class: "count" }, items.filter((i) => i.data.folder === name).length))));
  if (!folders.length) $("#folder-list").append(h("p", { class: "hint pad" }, "Add a folder to an item to see it here."));
  $("#folder-options").replaceChildren(...folders.map((f) => h("option", { value: f })));
  for (const b of $$(".nav-item")) b.classList.toggle("active", b.dataset.filter === state.filter);
  const t = $("#toggle-hidden");
  t.classList.toggle("on", state.showHidden);
  t.setAttribute("aria-pressed", String(state.showHidden));
  t.firstElementChild.textContent = state.showHidden ? "🙈 Hide hidden items" : "👁 Show hidden items";
}

function toggleShowHidden(force) {
  state.showHidden = force ?? !state.showHidden;
  const sel = state.items.get(state.selected);
  if (!state.showHidden && sel?.data.hidden) state.selected = null;
  if (!state.showHidden && state.filter.startsWith("folder:") && !visibleItems().some((i) => i.data.folder === state.filter.slice(7))) state.filter = "all";
  renderAll();
}

function renderList() {
  const isAudit = state.filter === "audit" && !state.search;
  $("#audit-pane").hidden = !isAudit;
  $("#item-list").hidden = isAudit;
  const titles = { all: "All items", favorites: "Favorites", totp: "Authenticator", audit: "Security report" };
  $("#list-title").textContent = state.search ? `Search: “${state.search}”` : titles[state.filter] || state.filter.slice(7);
  if (isAudit) { $("#list-count").textContent = ""; renderAudit(); return; }

  const list = sortedItems().filter(matches);
  $("#list-count").textContent = list.length;
  if (!list.length) {
    $("#item-list").replaceChildren(h("li", { class: "empty" },
      state.items.size ? "Nothing matches." : "Your vault is empty. Click “+ New” or import your old passwords in Settings → Import."));
    return;
  }
  $("#item-list").replaceChildren(...list.map((item) => {
    const d = item.data;
    const sub = state.filter === "totp" && d.totp ? totpWidget(item) : (d.username || hostOf(d.url) || "");
    return h("li", { class: item.id === state.selected ? "active" : "", dataset: { id: item.id }, tabindex: "0" },
      avatar(d.name),
      h("div", { class: "meta" }, h("div", { class: "title" }, d.name || "(no name)"), h("div", { class: "sub" }, sub)),
      d.hidden ? h("span", { class: "hidden-mark", title: "Hidden item" }, "🙈") : null,
      d.favorite ? h("span", { class: "star", title: "Favorite" }, "★") : null);
  }));
  updateTotps();
}

function avatar(name, big = false) {
  const el = h("div", { class: `avatar${big ? " big" : ""}`, "aria-hidden": "true" }, (name || "?").trim().charAt(0) || "?");
  el.style.background = avatarColor(name);
  return el;
}

function field(label, value, { mono = false, pre = false, actions = [], valueNode = null } = {}) {
  return h("div", { class: "field" },
    h("div", { class: "grow" }, h("div", { class: "k" }, label),
      valueNode || h("div", { class: `v${mono ? " mono" : ""}${pre ? " pre" : ""}` }, value)),
    ...actions);
}

function renderDetail() {
  const pane = $("#detail");
  const item = state.items.get(state.selected);
  if (!item) {
    pane.replaceChildren(h("p", { class: "empty" }, state.items.size ? "Select an item." : ""));
    $("#view-vault").classList.remove("show-detail");
    return;
  }
  const d = item.data;
  const href = safeHref(d.url);
  const pwValue = h("div", { class: "v mono" }, "••••••••••••");
  let shown = false;
  const st = strength(d.password || "");

  const fields = [];
  if (d.username) fields.push(field("Username", d.username, {
    actions: [h("button", { class: "icon-btn", title: "Copy username", onclick: () => copy(d.username, "Username") }, "⧉")],
  }));
  if (d.password) fields.push(field(`Password · ${st.label}`, null, {
    valueNode: pwValue,
    actions: [
      h("button", { class: "icon-btn", title: "Show/hide", onclick: () => { shown = !shown; pwValue.textContent = shown ? d.password : "••••••••••••"; } }, "👁"),
      h("button", { class: "icon-btn", title: "Copy password", onclick: () => copy(d.password, "Password") }, "⧉"),
    ],
  }));
  if (d.totp) fields.push(field("One-time code", null, {
    valueNode: totpWidget(item, true),
    actions: [h("button", { class: "icon-btn", title: "Copy code", onclick: async () => copy((await C.totpCode(d.totp)).code, "Code") }, "⧉")],
  }));
  if (d.url) fields.push(field("Website", null, {
    valueNode: href ? h("a", { class: "v", href, target: "_blank", rel: "noopener noreferrer" }, d.url) : h("div", { class: "v" }, d.url),
    actions: [h("button", { class: "icon-btn", title: "Copy URL", onclick: () => copy(d.url, "URL") }, "⧉")],
  }));
  if (d.folder) fields.push(field("Folder", d.folder));
  if (d.notes) fields.push(field("Notes", d.notes, { pre: true }));

  const history = (d.history || []).length
    ? h("details", { class: "history" }, h("summary", {}, `Password history (${d.history.length})`),
      h("ul", {}, d.history.map((p) => h("li", {}, `${new Date(p.changed * 1000).toLocaleDateString()} — `,
        h("button", { class: "btn ghost small", onclick: () => copy(p.password, "Old password") }, "copy")))))
    : null;

  pane.replaceChildren(h("div", { class: "detail" },
    h("div", { class: "detail-head" },
      h("button", { class: "icon-btn back-btn", onclick: () => $("#view-vault").classList.remove("show-detail"), "aria-label": "Back" }, "←"),
      avatar(d.name, true),
      h("div", { class: "grow" }, h("h2", {}, d.name || "(no name)"), h("div", { class: "muted" }, hostOf(d.url))),
      h("button", { class: "icon-btn", title: d.hidden ? "Unhide (show normally)" : "Hide (only shown with “Show hidden items”)", onclick: () => toggleItemHidden(item) }, d.hidden ? "🙈" : "👁"),
      h("button", { class: "icon-btn", title: d.favorite ? "Unfavorite" : "Favorite", onclick: () => toggleFavorite(item) }, d.favorite ? "★" : "☆"),
      h("button", { class: "btn", onclick: () => openEditor(item) }, "Edit"),
      h("button", { class: "btn danger-outline", onclick: () => deleteItem(item) }, "Delete")),
    fields.length ? h("div", { class: "fields" }, fields) : h("p", { class: "muted" }, "This item has no fields."),
    history,
    h("div", { class: "detail-foot" },
      `Created ${timeAgo(item.created_at)} · Updated ${timeAgo(item.updated_at)}`,
      d.pwChanged ? ` · Password changed ${timeAgo(d.pwChanged)}` : "")));
  updateTotps();
}

function select(id) {
  state.selected = id;
  for (const li of $$("#item-list li")) li.classList.toggle("active", li.dataset.id === id);
  renderDetail();
  $("#view-vault").classList.add("show-detail");
}

// ============================================================================ item CRUD
async function saveItem(existing, data) {
  const blob = await C.encryptJSON(state.vaultKey, data);
  const saved = existing
    ? await api("PUT", `/items/${existing.id}`, { data: blob, revision: existing.revision })
    : await api("POST", "/items", { data: blob });
  state.items.set(saved.id, { ...saved, data });
  return saved.id;
}

function openEditor(item = null, preset = {}) {
  const dlg = $("#dlg-item");
  const f = $("#form-item");
  f.reset();
  setError(f, "");
  $("#item-dlg-title").textContent = item ? "Edit item" : "New item";
  const d = item ? item.data : { folder: state.filter.startsWith("folder:") ? state.filter.slice(7) : "", favorite: state.filter === "favorites", ...preset };
  for (const k of ["name", "username", "password", "url", "folder", "totp", "notes"]) f[k].value = d[k] || "";
  f.favorite.checked = !!d.favorite;
  f.elements.hidden.checked = !!d.hidden;
  f.password.type = "password";
  updateItemMeter();
  dlg.returnValue = "";
  dlg.showModal();
  f.name.focus();

  f.onsubmit = async (e) => {
    e.preventDefault();
    const data = {
      ...(item ? item.data : {}),
      name: f.name.value.trim(), username: f.username.value.trim(), password: f.password.value,
      url: f.url.value.trim(), folder: f.folder.value.trim(), totp: f.totp.value.trim(),
      notes: f.notes.value, favorite: f.favorite.checked, hidden: f.elements.hidden.checked,
    };
    if (!data.name) return setError(f, "Give the item a name");
    if (data.totp) {
      try { if (!(await C.totpCode(data.totp))) throw new Error(); }
      catch { return setError(f, "The authenticator key is not a valid base32 secret or otpauth:// URI"); }
    }
    const old = item?.data.password;
    if (!item || old !== data.password) data.pwChanged = Math.floor(Date.now() / 1000);
    if (item && old && old !== data.password) data.history = [{ password: old, changed: data.pwChanged }, ...(item.data.history || [])].slice(0, 10);
    try {
      const id = await saveItem(item, data);
      dlg.close();
      state.audit = null;
      if (data.hidden && !state.showHidden) {
        state.selected = null;
        renderAll();
        toast(item ? "Saved and hidden" : "Hidden item added — use “Show hidden items” to see it");
      } else {
        renderSidebar(); renderList(); select(id);
        toast(item ? "Saved" : "Item added");
      }
    } catch (err) {
      setError(f, err.message);
    }
  };
}
const updateItemMeter = bindMeter($("#form-item [name=password]"), $("#form-item .meter"));

async function deleteItem(item) {
  if (!confirm(`Delete “${item.data.name}”? This cannot be undone.`)) return;
  try {
    await api("DELETE", `/items/${item.id}`);
    state.items.delete(item.id);
    state.selected = null;
    renderAll();
    toast("Deleted");
  } catch (err) { toast(err.message, true); }
}

async function toggleItemHidden(item) {
  try {
    await saveItem(item, { ...item.data, hidden: !item.data.hidden });
    if (!item.data.hidden && !state.showHidden) state.selected = null;
    renderAll();
    toast(item.data.hidden ? "Item unhidden" : "Item hidden");
  } catch (err) { toast(err.message, true); }
}

async function toggleFavorite(item) {
  try {
    await saveItem(item, { ...item.data, favorite: !item.data.favorite });
    renderAll();
  } catch (err) { toast(err.message, true); }
}

// ============================================================================ security report
function computeAudit() {
  const items = visibleItems().filter((i) => i.data.password);
  const byPw = new Map();
  for (const i of items) byPw.set(i.data.password, [...(byPw.get(i.data.password) || []), i]);
  const reused = [...byPw.values()].filter((g) => g.length > 1);
  const weak = items.filter((i) => strength(i.data.password).score <= 1);
  const yearAgo = Date.now() / 1000 - 365 * 86400;
  const old = items.filter((i) => (i.data.pwChanged || i.created_at) < yearAgo);
  const breached = state.audit ? items.filter((i) => state.audit.get(i.data.password) > 0) : [];
  const flagged = new Set([...reused.flat(), ...weak, ...breached].map((i) => i.id));
  const score = items.length ? Math.round(100 * (1 - flagged.size / items.length)) : 100;
  return { items, reused, weak, old, breached, issueCount: flagged.size, score };
}

function renderAudit() {
  const a = computeAudit();
  const link = (i) => h("li", { onclick: () => select(i.id) }, i.data.name, i.data.username ? h("span", { class: "muted" }, ` · ${i.data.username}`) : null);
  const card = (title, desc, list) => h("div", { class: "audit-card" }, h("h3", {}, title), h("p", { class: "hint" }, desc), list);
  $("#audit-pane").replaceChildren(
    h("div", { class: "audit-card row between" },
      h("div", {}, h("div", { class: "score-big" }, `${a.score}%`), h("div", { class: "muted" }, `of ${a.items.length} passwords have no known issues`)),
      h("button", { class: "btn", onclick: runBreachCheck }, state.audit ? "↻ Re-check breaches" : "Check for breaches")),
    card(`Breached passwords (${state.audit ? a.breached.length : "?"})`,
      state.audit ? "These passwords appear in known data breaches. Change them now."
        : "Checks Have I Been Pwned using k-anonymity: only the first 5 characters of each password's SHA-1 hash are sent.",
      h("ul", {}, a.breached.map((i) => h("li", { onclick: () => select(i.id) }, `${i.data.name} — seen ${state.audit.get(i.data.password).toLocaleString()}×`)))),
    card(`Reused passwords (${a.reused.length} groups)`, "If one site leaks, all of these accounts are exposed.",
      h("div", {}, a.reused.map((g) => h("ul", {}, g.map(link))))),
    card(`Weak passwords (${a.weak.length})`, "Short or predictable. Use the generator to replace them.", h("ul", {}, a.weak.map(link))),
    card(`Not changed in over a year (${a.old.length})`, "Consider rotating important ones.", h("ul", {}, a.old.map(link))),
  );
}

async function runBreachCheck() {
  const pws = [...new Set(Array.from(state.items.values()).map((i) => i.data.password).filter(Boolean))];
  if (!pws.length) return;
  const results = new Map();
  try {
    await busy(`Checking ${pws.length} passwords…`, async () => {
      for (const [n, pw] of pws.entries()) {
        $("#busy-text").textContent = `Checking ${n + 1} / ${pws.length}…`;
        results.set(pw, await C.pwnedCount(pw));
      }
    });
    state.audit = results;
    renderSidebar(); renderList();
  } catch (err) {
    toast(`Breach check failed: ${err.message}`, true);
  }
}

// ============================================================================ generator
let generatorTarget = null;

function openGenerator(target = null) {
  generatorTarget = target;
  const g = prefs.gen;
  $("#gen-length").value = g.length;
  for (const k of ["lower", "upper", "digits", "symbols", "ambiguous"]) $(`#gen-${k}`).checked = g[k];
  $("#gen-use").hidden = !target;
  regenerate();
  $("#dlg-generator").showModal();
}

function regenerate() {
  const g = prefs.gen = {
    length: parseInt($("#gen-length").value, 10),
    ...Object.fromEntries(["lower", "upper", "digits", "symbols", "ambiguous"].map((k) => [k, $(`#gen-${k}`).checked])),
  };
  savePrefs();
  $("#gen-length-label").textContent = g.length;
  const pw = generatePassword(g);
  $("#gen-value").textContent = pw;
  const s = strength(pw);
  $("#dlg-generator .meter").dataset.score = s.score;
}

$("#dlg-generator").addEventListener("close", () => {
  if ($("#dlg-generator").returnValue === "use" && generatorTarget) {
    generatorTarget.value = $("#gen-value").textContent;
    generatorTarget.type = "text";
    generatorTarget.dispatchEvent(new Event("input"));
  }
  generatorTarget = null;
});

// ============================================================================ settings
function openSettings() {
  $("#set-autolock").value = String(prefs.autolock);
  $("#set-clipboard").value = String(prefs.clipboard);
  $("#set-theme").value = prefs.theme;
  $("#import-status").textContent = "";
  for (const f of $$("#dlg-settings form")) { f.reset(); setError(f, ""); }
  $("#about-line").textContent = `Logged in as ${state.me.username} · account created ${new Date(state.me.created_at * 1000).toLocaleDateString()} · ${visibleItems().length} items`;
  renderTotpSection();
  loadSessions();
  $("#dlg-settings").showModal();
}

/** Re-derives keys from a typed master password and proves it's right by unwrapping the vault key. */
async function verifyMaster(password) {
  const keys = await C.deriveKeys(password, state.me.kdf_salt, state.me.kdf_iterations);
  try { await C.unwrapVaultKey(keys.encKey, state.me.protected_key); }
  catch { throw new Error("Master password is incorrect"); }
  return keys;
}

async function onChangePassword(e) {
  e.preventDefault();
  const f = e.currentTarget;
  setError(f, "");
  if (f.new.value !== f.new2.value) return setError(f, "The new passwords don't match");
  if (strength(f.new.value).score < 2) return setError(f, "The new master password is too weak");
  try {
    await busy("Re-encrypting vault key…", async () => {
      const cur = await verifyMaster(f.current.value);
      const salt = C.b64encode(C.randomBytes(16));
      const iterations = Math.max(state.config.default_kdf_iterations, state.me.kdf_iterations);
      const next = await C.deriveKeys(f.new.value, salt, iterations);
      const wrapped = await C.rewrapVaultKey(cur.encKey, state.me.protected_key, next.encKey);
      state.me = await api("POST", "/account/password", {
        current_auth_hash: cur.authHash, new_auth_hash: next.authHash,
        new_kdf_salt: salt, new_kdf_iterations: iterations, new_protected_key: wrapped,
      });
    });
    f.reset();
    toast("Master password changed");
  } catch (err) { setError(f, err.message); }
}

function renderTotpSection() {
  const box = $("#totp-section");
  const enabled = state.me.totp_enabled;
  $("#totp-badge").textContent = enabled ? "On" : "Off";
  $("#totp-badge").classList.toggle("on", enabled);
  if (enabled) {
    const form = h("form", { class: "stack" },
      h("p", { class: "hint" }, "Two-factor authentication is on. You need a code from your authenticator app to log in."),
      h("label", {}, "Master password", h("input", { type: "password", name: "password", required: true, autocomplete: "current-password" })),
      h("label", {}, "Current code", h("input", { name: "code", inputmode: "numeric", required: true, autocomplete: "one-time-code" })),
      h("button", { class: "btn danger-outline" }, "Turn off two-factor"),
      h("p", { class: "error" }));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await busy("Verifying…", async () => {
          const { authHash } = await verifyMaster(form.password.value);
          await api("POST", "/2fa/disable", { auth_hash: authHash, code: form.code.value });
        });
        state.me.totp_enabled = false;
        renderTotpSection();
        toast("Two-factor authentication turned off");
      } catch (err) { setError(form, err.message); }
    });
    box.replaceChildren(form);
    return;
  }
  const form = h("form", { class: "stack" },
    h("p", { class: "hint" }, "Protect logins with a 6-digit code from an authenticator app (Aegis, Google Authenticator, 2FAS, Bitwarden…)."),
    h("label", {}, "Master password", h("input", { type: "password", name: "password", required: true, autocomplete: "current-password" })),
    h("button", { class: "btn" }, "Set up two-factor"),
    h("p", { class: "error" }));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const setup = await busy("Verifying…", async () => {
        const { authHash } = await verifyMaster(form.password.value);
        return api("POST", "/2fa/setup", { auth_hash: authHash });
      });
      const confirmForm = h("form", { class: "stack" },
        h("p", {}, "1. In your authenticator app, add an account and enter this setup key:"),
        h("div", { class: "secret-box" }, setup.secret.replace(/(.{4})/g, "$1 ").trim()),
        h("p", { class: "hint" }, "Or paste this URI into an app that supports it:"),
        h("div", { class: "secret-box small" }, setup.uri),
        h("div", { class: "row" },
          h("button", { type: "button", class: "btn", onclick: () => copy(setup.secret, "Setup key") }, "Copy key"),
          h("button", { type: "button", class: "btn", onclick: () => copy(setup.uri, "URI") }, "Copy URI")),
        h("label", {}, "2. Enter the 6-digit code it shows", h("input", { name: "code", inputmode: "numeric", required: true, autocomplete: "one-time-code" })),
        h("button", { class: "btn primary" }, "Turn on two-factor"),
        h("p", { class: "error" }));
      confirmForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        try {
          await api("POST", "/2fa/enable", { code: confirmForm.code.value });
          state.me.totp_enabled = true;
          renderTotpSection();
          toast("Two-factor authentication is on");
        } catch (err) { setError(confirmForm, err.message); }
      });
      box.replaceChildren(confirmForm);
    } catch (err) { setError(form, err.message); }
  });
  box.replaceChildren(form);
}

async function loadSessions() {
  try {
    const { sessions } = await api("GET", "/sessions");
    $("#session-list").replaceChildren(...sessions.map((s) => h("li", {},
      h("strong", {}, s.current ? "This device" : (s.ip || "unknown")), ` · active ${timeAgo(s.last_seen)}`,
      h("div", { class: "muted" }, (s.user_agent || "").slice(0, 120)))));
  } catch { /* ignore */ }
}

async function importPlainItems(items, source) {
  const status = $("#import-status");
  if (!items.length) { status.textContent = "Nothing to import."; return; }
  await busy(`Encrypting ${items.length} items…`, async () => {
    const blobs = [];
    for (const d of items) {
      const now = Math.floor(Date.now() / 1000);
      blobs.push(await C.encryptJSON(state.vaultKey, { favorite: false, folder: "", notes: "", totp: "", url: "", username: "", pwChanged: now, ...d }));
    }
    for (let i = 0; i < blobs.length; i += 500) await api("POST", "/items/import", { items: blobs.slice(i, i + 500) });
    await loadItems();
  });
  state.audit = null;
  renderAll();
  status.textContent = `✓ Imported ${items.length} items from ${source}.`;
  toast(`Imported ${items.length} items`);
}

async function onImportCSV(e) {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  try { await importPlainItems(csvToItems(await readFile(file)), file.name); }
  catch (err) { $("#import-status").textContent = `✗ ${err.message}`; }
}

async function onImportBackup(e) {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  try {
    const backup = JSON.parse(await readFile(file));
    if (backup.format !== "pwmanager-backup") throw new Error("Not a pwManager backup file");
    const pw = await promptPassword("Backup password", "Enter the master password that was in use when this backup was made.");
    if (pw === null) return;
    const items = await busy("Decrypting backup…", async () => {
      const { encKey } = await C.deriveKeys(pw, backup.kdf_salt, backup.kdf_iterations);
      let key;
      try { ({ key } = await C.unwrapVaultKey(encKey, backup.protected_key)); }
      catch { throw new Error("Wrong password for this backup"); }
      return Promise.all(backup.items.map((b) => C.decryptJSON(key, b)));
    });
    await importPlainItems(items, file.name);
  } catch (err) { $("#import-status").textContent = `✗ ${err.message}`; }
}

async function onImportLegacy() {
  const keyFile = $("#import-legacy-key").files[0];
  const passFile = $("#import-legacy-pass").files[0];
  const status = $("#import-status");
  if (!keyFile || !passFile) { status.textContent = "Choose both the .key file and the .pass file."; return; }
  try {
    const key = await readFile(keyFile);
    const lines = (await readFile(passFile)).split(/\r?\n/).filter((l) => l.trim());
    const folder = $("#import-legacy-folder").value.trim();
    const items = [];
    for (const line of lines) {
      const i = line.lastIndexOf(":");
      if (i < 0) continue;
      const site = line.slice(0, i).trim();
      const password = await C.fernetDecrypt(key, line.slice(i + 1));
      items.push({ name: site, url: /^[\w-]+(\.[\w-]+)+$/.test(site) ? site : "", password, folder });
    }
    await importPlainItems(items, passFile.name);
    $("#import-legacy-key").value = ""; $("#import-legacy-pass").value = "";
  } catch (err) { status.textContent = `✗ ${err.message}`; }
}

async function exportBackup() {
  const { items } = await api("GET", "/items");
  const backup = {
    format: "pwmanager-backup", version: 1, exported_at: new Date().toISOString(), username: state.me.username,
    kdf_salt: state.me.kdf_salt, kdf_iterations: state.me.kdf_iterations, protected_key: state.me.protected_key,
    items: items.map((i) => i.data),
  };
  download(`pwmanager-backup-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(backup, null, 1), "application/json");
  toast("Encrypted backup downloaded");
}

async function exportCSV() {
  const pw = await promptPassword("Export unencrypted CSV", "Anyone who gets this file can read every password. Enter your master password to continue.", { okLabel: "Export" });
  if (pw === null) return;
  try {
    await busy("Verifying…", () => verifyMaster(pw));
  } catch (err) { toast(err.message, true); return; }
  const rows = [["folder", "favorite", "hidden", "name", "url", "username", "password", "totp", "notes"],
    ...sortedItems(Array.from(state.items.values())).map(({ data: d }) => [d.folder, d.favorite ? 1 : "", d.hidden ? 1 : "", d.name, d.url, d.username, d.password, d.totp, d.notes])];
  download(`pwmanager-export-${new Date().toISOString().slice(0, 10)}.csv`, toCSV(rows), "text/csv");
}

async function onDeleteAccount(e) {
  e.preventDefault();
  const f = e.currentTarget;
  if (f.confirm.value !== "DELETE") return setError(f, "Type DELETE to confirm");
  try {
    await busy("Deleting…", async () => {
      const { authHash } = await verifyMaster(f.password.value);
      await api("POST", "/account/delete", { auth_hash: authHash });
    });
    lock(true);
    state.me = null;
    try { localStorage.removeItem("pwm-has-account"); } catch { /* ignore */ }
    state.config = await api("GET", "/config");
    showAuth();
    toast("Account deleted");
  } catch (err) { setError(f, err.message); }
}

// ============================================================================ wiring
function wire() {
  for (const b of $$("[data-auth-tab]")) b.addEventListener("click", () => switchAuthTab(b.dataset.authTab));
  $("#form-login").addEventListener("submit", onLogin);
  $("#form-register").addEventListener("submit", onRegister);
  $("#form-unlock").addEventListener("submit", onUnlock);
  bindMeter($("#form-register [name=password]"), $("#form-register .meter"));
  bindMeter($("#form-change-pw [name=new]"), $("#form-change-pw .meter"));
  $("#form-change-pw").addEventListener("submit", onChangePassword);
  $("#form-delete").addEventListener("submit", onDeleteAccount);
  $("#import-csv").addEventListener("change", onImportCSV);
  $("#import-backup").addEventListener("change", onImportBackup);

  // Generator controls
  for (const id of ["#gen-length", "#gen-lower", "#gen-upper", "#gen-digits", "#gen-symbols", "#gen-ambiguous"]) $(id).addEventListener("input", regenerate);

  // Settings prefs
  $("#set-autolock").addEventListener("change", (e) => { prefs.autolock = parseInt(e.target.value, 10); savePrefs(); });
  $("#set-clipboard").addEventListener("change", (e) => { prefs.clipboard = parseInt(e.target.value, 10); savePrefs(); });
  $("#set-theme").addEventListener("change", (e) => { prefs.theme = e.target.value; savePrefs(); applyTheme(); });

  // Search
  $("#search").addEventListener("input", (e) => { state.search = e.target.value.trim(); renderList(); });

  // List clicks + keyboard
  $("#item-list").addEventListener("click", (e) => { const li = e.target.closest("li[data-id]"); if (li) select(li.dataset.id); });
  $("#item-list").addEventListener("keydown", (e) => {
    const li = e.target.closest("li[data-id]");
    if (!li) return;
    if (e.key === "Enter") select(li.dataset.id);
    if (e.key === "ArrowDown") { e.preventDefault(); li.nextElementSibling?.focus(); }
    if (e.key === "ArrowUp") { e.preventDefault(); li.previousElementSibling?.focus(); }
  });

  // Sidebar filters (delegated, folders are dynamic)
  $("#sidebar").addEventListener("click", (e) => {
    const b = e.target.closest("[data-filter]");
    if (!b) return;
    state.filter = b.dataset.filter;
    $("#view-vault").classList.remove("show-sidebar");
    renderSidebar(); renderList();
  });

  // Generic actions
  document.addEventListener("click", async (e) => {
    const el = e.target.closest("[data-action]");
    if (el) {
      const actions = {
        logout, lock: () => lock(),
        "new-item": () => openEditor(),
        generator: () => openGenerator(),
        settings: openSettings,
        regen: regenerate,
        "copy-generated": () => copy($("#gen-value").textContent, "Password"),
        "toggle-visibility": () => { const i = el.closest(".input-row").querySelector("input"); i.type = i.type === "password" ? "text" : "password"; },
        "fill-generated": () => openGenerator(el.closest(".input-row").querySelector("input")),
        "toggle-hidden": () => toggleShowHidden(),
        "toggle-sidebar": () => $("#view-vault").classList.toggle("show-sidebar"),
        "import-legacy": onImportLegacy,
        "export-backup": () => exportBackup().catch((err) => toast(err.message, true)),
        "export-csv": exportCSV,
        "revoke-sessions": async () => {
          try { const r = await api("POST", "/sessions/revoke-others"); toast(`Logged out ${r.revoked} other session(s)`); loadSessions(); }
          catch (err) { toast(err.message, true); }
        },
      };
      actions[el.dataset.action]?.();
    }
    if (e.target.closest("[data-close]")) e.target.closest("dialog").close();
  });

  // Keyboard shortcuts
  document.addEventListener("keydown", (e) => {
    if (!state.vaultKey || $("dialog[open]")) return;
    const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName);
    if (e.key === "/" && !typing) { e.preventDefault(); $("#search").focus(); }
    else if (e.key === "h" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); toggleShowHidden(); }
    else if (e.key === "n" && !typing && !e.ctrlKey && !e.metaKey) { e.preventDefault(); openEditor(); }
    else if (e.key === "Escape" && document.activeElement === $("#search")) { $("#search").value = ""; state.search = ""; renderList(); $("#search").blur(); }
  });
}

// ============================================================================ boot
async function boot() {
  applyTheme();
  wire();
  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    document.body.replaceChildren(h("div", { class: "auth-wrap" }, h("div", { class: "card auth-card" },
      h("h1", {}, "HTTPS required"),
      h("p", {}, "pwManager encrypts your vault in the browser with the Web Crypto API, which browsers only allow over HTTPS (or on localhost)."),
      h("p", { class: "muted" }, "Put the server behind a reverse proxy with TLS, e.g. Caddy — see the README."))));
    return;
  }
  try { state.config = await api("GET", "/config"); } catch { /* defaults */ }
  try {
    state.me = await api("GET", "/me");
    showUnlock();
  } catch {
    showAuth();
  }
}

boot();
