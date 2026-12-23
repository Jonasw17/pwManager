import { getSettings, saveSettings, lock } from "./lib/vault.js";

const f = document.getElementById("f");
const status = document.getElementById("status");
const s = await getSettings();
f.vaultUrl.value = s.vaultUrl;
f.autolockMinutes.value = String(s.autolockMinutes);
f.clipboardSeconds.value = String(s.clipboardSeconds);

f.addEventListener("submit", async (e) => {
  e.preventDefault();
  let origin;
  try {
    const u = new URL(f.vaultUrl.value.trim());
    if (u.protocol !== "https:") throw new Error();
    origin = u.origin;
  } catch { status.textContent = "Enter an https:// address."; return; }
  // Only ask for access to the vault itself; the extension never gets access to other sites.
  const granted = await chrome.permissions.request({ origins: [`${origin}/*`] });
  if (!granted) { status.textContent = "Access to the vault address is needed."; return; }
  if (!s.vaultUrl || origin !== new URL(s.vaultUrl).origin) await lock();
  await saveSettings({ vaultUrl: origin, autolockMinutes: +f.autolockMinutes.value, clipboardSeconds: +f.clipboardSeconds.value });
  status.textContent = "Saved ✓";
});
