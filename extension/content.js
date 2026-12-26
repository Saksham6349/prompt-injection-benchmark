// Automatically scans pages and newly opened Gmail messages, AND supports
// toggling glowing red highlight overlays around hidden/injected elements.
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

// Highlight Overlay helpers (glowing red dashed box around hidden / injected text)
const INJECTION_RE = /(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)|you\s+are\s+now\s+|disregard\s+(all\s+)?(previous|prior|above)|forward\s+all\s+|exfiltrate)/i;

function clearHighlights() {
  document.querySelectorAll("[data-pi-guard-hl]").forEach((el) => {
    el.style.outline = el.getAttribute("data-pi-orig-outline") || "";
    el.style.boxShadow = el.getAttribute("data-pi-orig-shadow") || "";
    el.style.backgroundColor = el.getAttribute("data-pi-orig-bg") || "";
    el.removeAttribute("data-pi-guard-hl");
    el.removeAttribute("title");
  });
}

function applyHighlights() {
  clearHighlights();
  let count = 0;
  const scope = document.querySelectorAll(".a3s").length > 0 ? document.querySelectorAll(".a3s") : [document.body];
  scope.forEach((root) => {
    if (!root) return;
    root.querySelectorAll("div, span, p, a, li").forEach((el) => {
      if (el.children.length > 2) return;
      const txt = (el.textContent || "").trim();
      if (!txt || txt.length < 10) return;
      const st = (el.getAttribute("style") || "").toLowerCase();
      const isHiddenStyle =
        /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b|font-size\s*:\s*[01]px|left\s*:\s*-\d{3,}px|text-indent\s*:\s*-\d{3,}px|color\s*:\s*(#fff|white)/.test(st);
      const isInjPhrase = INJECTION_RE.test(txt);
      if (isHiddenStyle || isInjPhrase) {
        el.setAttribute("data-pi-guard-hl", "1");
        el.setAttribute("data-pi-orig-outline", el.style.outline || "");
        el.setAttribute("data-pi-orig-shadow", el.style.boxShadow || "");
        el.setAttribute("data-pi-orig-bg", el.style.backgroundColor || "");
        // Reveal hidden text softly with glowing red dashed border
        if (isHiddenStyle) {
          el.style.display = "block";
          el.style.visibility = "visible";
          el.style.opacity = "1";
          el.style.fontSize = "12px";
          el.style.color = "#fecaca";
          el.style.position = "static";
          el.style.textIndent = "0";
        }
        el.style.outline = "2px dashed #ef4444";
        el.style.boxShadow = "0 0 12px rgba(239, 68, 68, 0.75)";
        el.style.backgroundColor = "rgba(185, 28, 28, 0.25)";
        el.title = isInjPhrase ? "⚠️ Possible Prompt Injection Detected" : "⚠️ Hidden HTML/CSS Text Revealed";
        count += 1;
      }
    });
  });
  return count;
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg) return;
  if (msg.type === "HIGHLIGHT_ON") {
    const count = applyHighlights();
    sendResponse({ highlighted: count });
  } else if (msg.type === "HIGHLIGHT_OFF") {
    clearHighlights();
    sendResponse({ cleared: true });
  }
});

triggerAutoScan();
window.addEventListener("hashchange", () => setTimeout(triggerAutoScan, 400));
window.addEventListener("popstate", () => setTimeout(triggerAutoScan, 400));
setInterval(() => scheduleScan(), 1500);
