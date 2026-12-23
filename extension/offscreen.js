// Overwrites the clipboard with an empty string (called from the background worker).
chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.target !== "offscreen" || msg.type !== "clear-clipboard") return;
  const onCopy = (e) => { e.clipboardData.setData("text/plain", ""); e.preventDefault(); };
  document.addEventListener("copy", onCopy, { once: true });
  const t = document.getElementById("t");
  t.value = " ";
  t.select();
  document.execCommand("copy");
});
