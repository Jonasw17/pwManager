// Small, dependency-free helpers: DOM building, password generation, strength, CSV.

/** h("div", {class: "x", onclick}, child, "text") - never uses innerHTML, so vault data can't inject markup. */
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

// ----------------------------------------------------------------------------- generator
const SETS = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digits: "23456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.?/~",
};
const AMBIGUOUS = { lower: "l", upper: "IO", digits: "01" };

function randInt(n) {
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  do crypto.getRandomValues(buf); while (buf[0] >= limit);
  return buf[0] % n;
}

export function generatePassword({ length = 20, lower = true, upper = true, digits = true, symbols = true, ambiguous = false } = {}) {
  const chosen = Object.entries({ lower, upper, digits, symbols })
    .filter(([, on]) => on)
    .map(([name]) => SETS[name] + (ambiguous ? AMBIGUOUS[name] || "" : ""));
  if (!chosen.length) chosen.push(SETS.lower);
  length = Math.max(length, chosen.length);
  const all = chosen.join("");
  const out = chosen.map((set) => set[randInt(set.length)]); // at least one of each set
  while (out.length < length) out.push(all[randInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = randInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join("");
}

// ----------------------------------------------------------------------------- strength
const COMMON = new Set(["password", "123456", "12345678", "qwerty", "abc123", "111111", "123123", "letmein",
  "welcome", "monkey", "dragon", "iloveyou", "admin", "football", "baseball", "sunshine", "master", "azerty",
  "passw0rd", "wachtwoord", "1234567890", "000000", "princess", "shadow", "trustno1"]);

/** Returns {score 0-4, label, bits}. A rough entropy estimate with penalties for obvious patterns. */
export function strength(pw) {
  if (!pw) return { score: 0, label: "Empty", bits: 0 };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  let bits = pw.length * Math.log2(Math.max(pool, 2));
  if (/(.)\1{2,}/.test(pw)) bits *= 0.75;
  if (/(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf|zxcv)/i.test(pw)) bits *= 0.7;
  const base = pw.toLowerCase().replace(/[^a-z]/g, "");
  if (COMMON.has(pw.toLowerCase()) || COMMON.has(base)) bits = Math.min(bits, 10);
  bits = Math.round(bits);
  const score = bits < 28 ? 0 : bits < 45 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, bits, label: ["Very weak", "Weak", "Fair", "Strong", "Very strong"][score] };
}

// ----------------------------------------------------------------------------- CSV
export function parseCSV(text) {
  const rows = [];
  let row = [], field = "", inQuotes = false;
  text = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some((f) => f !== "")) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.some((f) => f !== "")) rows.push(row);
  return rows;
}

export function toCSV(rows) {
  return rows.map((r) => r.map((f) => {
    const s = String(f ?? "");
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }).join(",")).join("\r\n");
}

/** Maps rows from Bitwarden / Chrome / Firefox / 1Password / generic CSV exports to vault items. */
export function csvToItems(text) {
  const [header, ...rows] = parseCSV(text);
  if (!header) return [];
  const cols = header.map((c) => c.trim().toLowerCase());
  const pick = (...names) => cols.findIndex((c) => names.includes(c));
  const idx = {
    name: pick("name", "title", "site", "account"),
    url: pick("url", "login_uri", "website", "uri", "origin_url"),
    username: pick("username", "login_username", "user", "email", "login"),
    password: pick("password", "login_password", "pass"),
    notes: pick("notes", "note", "extra", "comments"),
    folder: pick("folder", "group", "category", "grouping"),
    totp: pick("totp", "login_totp", "otp", "otpauth"),
    favorite: pick("favorite", "fav"),
    hidden: pick("hidden"),
  };
  if (idx.password < 0) throw new Error("CSV has no 'password' column");
  const get = (r, k) => (idx[k] >= 0 ? (r[idx[k]] ?? "").trim() : "");
  return rows.map((r) => {
    const url = get(r, "url");
    let name = get(r, "name");
    if (!name && url) { try { name = new URL(url).hostname; } catch { name = url; } }
    return {
      name: name || get(r, "username") || "Imported item",
      url, username: get(r, "username"), password: r[idx.password] ?? "",
      notes: get(r, "notes"), folder: get(r, "folder"), totp: get(r, "totp"),
      favorite: ["1", "true", "yes"].includes(get(r, "favorite").toLowerCase()),
      hidden: ["1", "true", "yes"].includes(get(r, "hidden").toLowerCase()),
    };
  }).filter((it) => it.password || it.username || it.notes);
}

// ----------------------------------------------------------------------------- misc
export function download(filename, text, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function readFile(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result);
    r.onerror = () => reject(r.error);
    r.readAsText(file);
  });
}

export function hostOf(url) {
  if (!url) return "";
  try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, ""); }
  catch { return ""; }
}

export function safeHref(url) {
  if (!url) return null;
  const full = /^[a-z]+:\/\//i.test(url) ? url : `https://${url}`;
  try { const u = new URL(full); return ["http:", "https:"].includes(u.protocol) ? u.href : null; }
  catch { return null; }
}

export function timeAgo(ts) {
  const s = Math.floor(Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} days ago`;
  return new Date(ts * 1000).toLocaleDateString();
}

export function avatarColor(name) {
  let hsh = 0;
  for (const ch of name || "?") hsh = (hsh * 31 + ch.charCodeAt(0)) >>> 0;
  return `hsl(${hsh % 360} 55% 45%)`;
}
