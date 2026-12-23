import { getSettings, getState, isUnlocked, items, lock, matchesFor, fill } from "./lib/vault.js";

// Auto-lock: checked every minute against the last time the vault was used.
async function ensureAlarm() {
  if (!(await chrome.alarms.get("autolock"))) chrome.alarms.create("autolock", { periodInMinutes: 1 });
}
chrome.runtime.onInstalled.addListener(ensureAlarm);
chrome.runtime.onStartup.addListener(ensureAlarm);

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === "autolock") {
    const { autolockMinutes } = await getSettings();
    const { lastUse } = await getState();
    if (autolockMinutes > 0 && lastUse && Date.now() - lastUse > autolockMinutes * 60000) await lock();
  } else if (alarm.name === "clear-clipboard") {
    await clearClipboard();
  }
});

// Clipboard clearing needs a document; MV3 service workers have none, so use an offscreen one.
async function clearClipboard() {
  if (!(await chrome.offscreen.hasDocument())) {
    await chrome.offscreen.createDocument({ url: "offscreen.html", reasons: ["CLIPBOARD"], justification: "Clear a copied password" });
  }
  await chrome.runtime.sendMessage({ target: "offscreen", type: "clear-clipboard" });
  setTimeout(() => chrome.offscreen.closeDocument().catch(() => {}), 1000);
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === "schedule-clipboard-clear") {
    // Alarms have a 30 s minimum; that matches the default setting.
    chrome.alarms.create("clear-clipboard", { when: Date.now() + Math.max(30, msg.seconds) * 1000 });
  }
});

// Ctrl+Shift+L: fill straight away when exactly one login matches, otherwise open the popup.
chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== "fill-login" || !tab?.id) return;
  if (await isUnlocked()) {
    const matches = matchesFor(await items(), tab.url);
    if (matches.length === 1) {
      try { await fill(tab.id, matches[0]); return; } catch { /* fall through to the popup */ }
    }
  }
  chrome.action.openPopup().catch(() => {});
});
