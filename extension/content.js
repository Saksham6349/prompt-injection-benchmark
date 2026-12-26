// Automatically scans pages and newly opened Gmail messages without debounce starvation.
let _lastKey = "";
let _lastScanAt = 0;
let _timer = null;

function extractPagePayload() {
  const gmailBodies = document.querySelectorAll(".a3s");
  if (gmailBodies.length > 0) {
    return Array.from(gmailBodies).map((el) => el.innerHTML).join("\n\n").slice(0, 20000);
  }
  const root = document.querySelector("main") || document.body;
  if (!root) return "";
  const clone = root.cloneNode(true);
  clone.querySelectorAll("script, style, noscript").forEach((n) => n.remove());
  return clone.innerHTML.slice(0, 20000);
}

function triggerAutoScan() {
  _timer = null;
  _lastScanAt = Date.now();
  const html = extractPagePayload();
  if (!html) return;
  const key = `${location.href}|${html.length}|${html.slice(0, 80)}`;
  if (key === _lastKey) return;
  _lastKey = key;
  try {
    chrome.runtime.sendMessage({ type: "AUTO_SCAN", url: location.href, html });
  } catch (_e) {
    // Extension reloaded; refresh tab
  }
}

function scheduleScan() {
  const elapsed = Date.now() - _lastScanAt;
  if (elapsed >= 1200) {
    if (_timer) clearTimeout(_timer);
    triggerAutoScan();
  } else if (!_timer) {
    _timer = setTimeout(triggerAutoScan, 1200 - elapsed);
  }
}

// Run immediately on load, on hash/URL change (Gmail navigation), and throttled DOM changes
triggerAutoScan();
window.addEventListener("hashchange", () => setTimeout(triggerAutoScan, 400));
window.addEventListener("popstate", () => setTimeout(triggerAutoScan, 400));
setInterval(() => scheduleScan(), 1500);
