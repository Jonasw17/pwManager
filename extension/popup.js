import * as V from "./lib/vault.js";

const $ = (s) => document.querySelector(s);
const settings = await V.getSettings();
const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}

let toastTimer;
function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.toggle("err", err);
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), err ? 3500 : 1600);
}

function show(view) {
  for (const v of ["#v-setup", "#v-locked", "#v-unlocked"]) $(v).hidden = v !== view;
  $("#btn-lock").hidden = view !== "#v-unlocked";
}

async function copy(text, label) {
  await navigator.clipboard.writeText(text);
  await V.touch();
  if (settings.clipboardSeconds > 0) chrome.runtime.sendMessage({ type: "schedule-clipboard-clear", seconds: settings.clipboardSeconds });
  toast(`${label} copied`);
}

function avatar(name) {
  let n = 0;
  for (const ch of name || "?") n = (n * 31 + ch.charCodeAt(0)) >>> 0;
  const el = h("div", { class: "avatar" }, (name || "?").trim().charAt(0) || "?");
  el.style.background = `hsl(${n % 360} 55% 45%)`;
  return el;
}

function row(item, canFill) {
  const actions = [];
  if (canFill) actions.push(h("button", { class: "btn primary small", title: "Fill this login", onclick: () => doFill(item) }, "Fill"));
  if (item.username) actions.push(h("button", { class: "icon", title: "Copy username", onclick: () => copy(item.username, "Username") }, "👤"));
  if (item.password) actions.push(h("button", { class: "icon", title: "Copy password", onclick: () => copy(item.password, "Password") }, "🔑"));
  if (item.totp) actions.push(h("button", { class: "icon", title: "Copy 2FA code", onclick: async () => copy((await V.totpCode(item.totp)).code, "Code") }, "⏱"));
  return h("li", {}, avatar(item.name),
    h("div", { class: "meta" }, h("div", { class: "name" }, item.name || "(no name)"), h("div", { class: "sub" }, item.username || V.hostOf(item.url))),
    actions);
}

async function doFill(item) {
  try {
    await V.fill(tab.id, item);
    window.close();
  } catch (e) { toast(e.message, true); }
}

async function renderList() {
  const all = await V.items();
  const q = $("#search").value.trim().toLowerCase();
  const matches = V.matchesFor(all, tab?.url || "");
  const host = (() => { try { return new URL(tab.url).hostname.replace(/^www\./, ""); } catch { return ""; } })();
  let list, title;
  if (q) {
    // Hidden items are only offered as matches for the site you are on, never in search.
    list = all.filter((i) => !i.hidden).filter((i) => [i.name, i.username, i.url, i.folder].some((v) => v.toLowerCase().includes(q)))
      .sort((a, b) => a.name.localeCompare(b.name)).slice(0, 50);
    title = `Search results (${list.length})`;
  } else {
    list = matches;
    title = host ? `Logins for ${host}` : "Logins for this page";
  }
  $("#list-title").textContent = title;
  const matchIds = new Set(matches.map((m) => m.id));
  $("#list").replaceChildren(...(list.length ? list.map((i) => row(i, matchIds.has(i.id)))
    : [h("li", { class: "empty" }, q ? "Nothing found." : "No saved login for this site. Search to copy one.")]));
}

function syncLabel(ts, offline) {
  const s = Math.round((Date.now() - ts) / 60000);
  $("#sync-status").textContent = `${offline ? "Offline copy · " : ""}Synced ${s < 1 ? "just now" : `${s} min ago`}`;
}

async function showUnlocked() {
  show("#v-unlocked");
  await V.touch();
  await renderList();
  $("#search").focus();
  const { syncedAt } = await V.getState();
  syncLabel(syncedAt || Date.now(), false);
  // Refresh in the background; keep the cached copy if the vault can't be reached right now.
  try { await V.sync(); await renderList(); syncLabel(Date.now(), false); }
  catch (e) { if (e.code === "locked") return showLocked(); syncLabel(syncedAt || Date.now(), true); }
}

function showLocked() {
  show("#v-locked");
  const f = $("#v-locked");
  f.username.value = settings.lastUsername || "";
  $("#row-user").hidden = !!settings.lastUsername;
  (settings.lastUsername ? f.password : f.username).focus();
}

$("#v-locked").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.currentTarget;
  const err = $("#lock-error");
  err.textContent = "";
  $("#btn-unlock").disabled = true;
  $("#btn-unlock").textContent = "Unlocking…";
  try {
    await V.unlock({ username: f.username.value, password: f.password.value, totp: f.totp.value.trim() });
    f.reset();
    await showUnlocked();
  } catch (ex) {
    if (ex.data?.totp_required) { $("#row-totp").hidden = false; f.totp.focus(); }
    if (ex.code === "auth" || ex.message.includes("username")) $("#row-user").hidden = false;
    err.textContent = ex.message;
  } finally {
    $("#btn-unlock").disabled = false;
    $("#btn-unlock").textContent = "Unlock";
  }
});

$("#search").addEventListener("input", renderList);
$("#search").addEventListener("keydown", async (e) => {
  if (e.key !== "Enter") return;
  const first = V.matchesFor(await V.items(), tab.url)[0];
  if (first && !$("#search").value) doFill(first);
});
$("#btn-lock").addEventListener("click", async () => { await V.lock(); showLocked(); });
$("#btn-options").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("#btn-setup").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("#btn-open").addEventListener("click", () => settings.vaultUrl ? chrome.tabs.create({ url: settings.vaultUrl }) : chrome.runtime.openOptionsPage());

if (!(await V.hasPermission(settings.vaultUrl))) show("#v-setup");
else if (await V.isUnlocked()) await showUnlocked();
else showLocked();
