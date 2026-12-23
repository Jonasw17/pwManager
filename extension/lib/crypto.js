// Client-side cryptography. The master password and decrypted vault never leave the browser.
//
//   masterKey = PBKDF2-SHA256(masterPassword, salt, iterations)          (256 bits)
//   encKey    = HKDF(masterKey, info="pwmanager-enc")   -> AES-256-GCM, wraps the vault key
//   authHash  = HKDF(masterKey, info="pwmanager-auth")  -> sent to the server to log in
//   vaultKey  = random AES-256-GCM key, encrypts every item
//
// Changing the master password only re-wraps the vault key; items stay as they are.

const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

export function b64encode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function b64decode(str) {
  const s = atob(str.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "") + "===".slice((str.length + 3) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export async function deriveKeys(password, saltB64, iterations) {
  const base = await subtle.importKey("raw", te.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const master = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: b64decode(saltB64), iterations }, base, 256);
  const hk = await subtle.importKey("raw", master, "HKDF", false, ["deriveBits", "deriveKey"]);
  const empty = new Uint8Array(0);
  const encKey = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: empty, info: te.encode("pwmanager-enc") },
    hk, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const authBits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: empty, info: te.encode("pwmanager-auth") }, hk, 256);
  return { encKey, authHash: b64encode(authBits) };
}

export async function encryptBytes(key, bytes) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, bytes);
  return `v1.${b64encode(iv)}.${b64encode(ct)}`;
}

export async function decryptBytes(key, blob) {
  const [ver, iv, ct] = blob.split(".");
  if (ver !== "v1" || !iv || !ct) throw new Error("Unknown ciphertext format");
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: b64decode(iv) }, key, b64decode(ct)));
}

export const encryptJSON = (key, obj) => encryptBytes(key, te.encode(JSON.stringify(obj)));
export const decryptJSON = async (key, blob) => JSON.parse(td.decode(await decryptBytes(key, blob)));

const importVaultKey = (raw) => subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);

/** New account: random vault key, wrapped with the master-derived key. */
export async function createVaultKey(encKey) {
  const raw = randomBytes(32);
  const protectedKey = await encryptBytes(encKey, raw);
  const vaultKey = await importVaultKey(raw);
  raw.fill(0);
  return { vaultKey, protectedKey };
}

export async function unwrapVaultKey(encKey, protectedKey) {
  const raw = await decryptBytes(encKey, protectedKey);
  const key = await importVaultKey(raw);
  return { key, raw };
}

/** Re-wrap an existing vault key with a new master-derived key (master password change). */
export async function rewrapVaultKey(oldEncKey, protectedKey, newEncKey) {
  const { raw } = await unwrapVaultKey(oldEncKey, protectedKey);
  const wrapped = await encryptBytes(newEncKey, raw);
  raw.fill(0);
  return wrapped;
}

// ----------------------------------------------------------------------------- TOTP
function base32Decode(input) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = input.toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error("Invalid base32 secret");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

/** Accepts a raw base32 secret or an otpauth:// URI. */
export function parseTotp(input) {
  input = (input || "").trim();
  if (!input) return null;
  let secret = input, digits = 6, period = 30, algorithm = "SHA-1";
  if (input.toLowerCase().startsWith("otpauth://")) {
    const url = new URL(input);
    secret = url.searchParams.get("secret") || "";
    digits = parseInt(url.searchParams.get("digits") || "6", 10);
    period = parseInt(url.searchParams.get("period") || "30", 10);
    const alg = (url.searchParams.get("algorithm") || "SHA1").toUpperCase();
    algorithm = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" }[alg] || "SHA-1";
  }
  return { key: base32Decode(secret), digits, period, algorithm };
}

export async function totpCode(input, now = Date.now()) {
  const p = parseTotp(input);
  if (!p || !p.key.length) return null;
  const counter = Math.floor(now / 1000 / p.period);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const key = await subtle.importKey("raw", p.key, { name: "HMAC", hash: p.algorithm }, false, ["sign"]);
  const mac = new Uint8Array(await subtle.sign("HMAC", key, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  const code = String(bin % 10 ** p.digits).padStart(p.digits, "0");
  const remaining = p.period - (Math.floor(now / 1000) % p.period);
  return { code, remaining, period: p.period };
}

// ----------------------------------------------------------------------------- legacy import
/** Decrypts a token from the old Python/Fernet version of this app. */
export async function fernetDecrypt(keyB64url, token) {
  const key = b64decode(keyB64url.trim());
  if (key.length !== 32) throw new Error("Invalid legacy key file");
  const data = b64decode(token.trim());
  if (data[0] !== 0x80 || data.length < 57) throw new Error("Invalid legacy token");
  const signed = data.subarray(0, data.length - 32);
  const mac = data.subarray(data.length - 32);
  const hmacKey = await subtle.importKey("raw", key.subarray(0, 16), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  if (!(await subtle.verify("HMAC", hmacKey, mac, signed))) throw new Error("Legacy key does not match this file");
  const aesKey = await subtle.importKey("raw", key.subarray(16), { name: "AES-CBC" }, false, ["decrypt"]);
  const pt = await subtle.decrypt({ name: "AES-CBC", iv: data.subarray(9, 25) }, aesKey, data.subarray(25, data.length - 32));
  return td.decode(pt);
}

// ----------------------------------------------------------------------------- breach check
/** Have I Been Pwned k-anonymity check: only the first 5 hex chars of the SHA-1 leave the browser. */
export async function pwnedCount(password) {
  const hash = Array.from(new Uint8Array(await subtle.digest("SHA-1", te.encode(password))))
    .map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  const res = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, {
    headers: { "Add-Padding": "true" }, referrerPolicy: "no-referrer", credentials: "omit",
  });
  if (!res.ok) throw new Error(`Breach check failed (${res.status})`);
  const suffix = hash.slice(5);
  for (const line of (await res.text()).split("\n")) {
    const [s, n] = line.trim().split(":");
    if (s === suffix) return parseInt(n, 10);
  }
  return 0;
}
