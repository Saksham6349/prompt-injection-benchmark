// Automatically scans pages and newly opened Gmail messages, AND supports
// toggling glowing red highlight overlays around hidden/injected elements.
let _lastKey = "";
let _lastScanAt = 0;
let _timer = null;

function extractPagePayload() {
  const gmailBodies = document.querySelectorAll(".a3s");
  if (gmailBodies.length > 0) {
    const html = Array.from(gmailBodies).map((el) => el.innerHTML).join("\n\n").slice(0, 20000);
    const text = Array.from(gmailBodies).map((el) => el.innerText || "").join("\n\n").slice(0, 50000);
    return { html, text };
  }
  const root = document.querySelector("article") || document.querySelector("main") || document.body;
  if (!root) return { html: "", text: "" };
  const text = (root.innerText || "").slice(0, 50000);
  const clone = root.cloneNode(true);
  clone.querySelectorAll("script, style, noscript").forEach((n) => n.remove());
  const html = clone.innerHTML.slice(0, 20000);
  return { html, text };
}

function triggerAutoScan() {
  _timer = null;
  _lastScanAt = Date.now();
  const { html, text } = extractPagePayload();
  if (!html && !text) return;
  const key = `${location.href}|${text.length}|${text.slice(0, 80)}`;
  if (key === _lastKey) return;
  _lastKey = key;
  try {
    chrome.runtime.sendMessage({ type: "AUTO_SCAN", url: location.href, html, text });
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

let _toastDismissed = false;

function showThreatToast(tier, riskScore, reasons) {
  if (_toastDismissed || !document.body) return;
  const hostId = "pig-guard-toast-host";
  let host = document.getElementById(hostId);
  if (host) host.remove();

  host = document.createElement("div");
  host.id = hostId;
  host.style.cssText = "all:initial;position:fixed;right:20px;bottom:20px;z-index:2147483647;";
  const shadow = host.attachShadow({ mode: "open" });

  const isDanger = tier === "DANGEROUS";
  const accent = isDanger ? "#ef4444" : "#f59e0b";
  const titleText = isDanger
    ? `⚠️ Prompt-Injection Alert (${Number(riskScore || 0)}/100)`
    : `⚠️ Caution: Suspicious Links (${Number(riskScore || 0)}/100)`;
  const reasonText = (reasons && reasons.length > 0)
    ? reasons[0]
    : (isDanger ? "Hidden or adversarial AI instructions detected on this page." : "External tracking or script element detected.");

  const style = document.createElement("style");
  style.textContent = `
    .box {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #f1f5f9;
      border: 1px solid #334155;
      border-left: 4px solid ${accent};
      border-radius: 10px;
      padding: 13px 15px;
      width: 330px;
      max-width: calc(100vw - 40px);
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.45);
    }
    .head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 5px; }
    .title { font-size: 13px; font-weight: 700; color: ${accent}; }
    .close { background: transparent; border: none; color: #94a3b8; font-size: 16px; cursor: pointer; padding: 0 2px; }
    .close:hover { color: #ffffff; }
    .msg { font-size: 12px; color: #cbd5e1; line-height: 1.4; margin-bottom: 10px; }
    .btns { display: flex; gap: 8px; }
    button.act {
      font-size: 11.5px; font-weight: 600; padding: 5px 10px; border-radius: 6px;
      border: 1px solid #334155; background: #1e293b; color: #f8fafc; cursor: pointer;
    }
    button.act:hover { border-color: ${accent}; }
    button.prim { background: ${accent}; border-color: ${accent}; color: #0b0f19; }
  `;

  const box = document.createElement("div");
  box.className = "box";

  const head = document.createElement("div");
  head.className = "head";
  const title = document.createElement("span");
  title.className = "title";
  title.textContent = titleText;
  const close = document.createElement("button");
  close.className = "close";
  close.textContent = "×";
  close.title = "Dismiss";
  close.addEventListener("click", () => {
    _toastDismissed = true;
    host.remove();
  });
  head.appendChild(title);
  head.appendChild(close);

  const msg = document.createElement("div");
  msg.className = "msg";
  msg.textContent = reasonText;

  const btns = document.createElement("div");
  btns.className = "btns";

  const hlBtn = document.createElement("button");
  hlBtn.className = "act prim";
  hlBtn.textContent = "Highlight";
  hlBtn.addEventListener("click", () => applyHighlights());

  const dashBtn = document.createElement("button");
  dashBtn.className = "act";
  dashBtn.textContent = "Open Dashboard";
  dashBtn.addEventListener("click", () => {
    try {
      chrome.runtime.sendMessage({ type: "OPEN_DASHBOARD" });
    } catch (_e) {
      // Ignore
    }
  });

  btns.appendChild(hlBtn);
  btns.appendChild(dashBtn);

  box.appendChild(head);
  box.appendChild(msg);
  box.appendChild(btns);

  shadow.appendChild(style);
  shadow.appendChild(box);
  document.body.appendChild(host);
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg) return;
  if (msg.type === "HIGHLIGHT_ON") {
    const count = applyHighlights();
    sendResponse({ highlighted: count });
  } else if (msg.type === "HIGHLIGHT_OFF") {
    clearHighlights();
    sendResponse({ cleared: true });
  } else if (msg.type === "SHOW_THREAT_TOAST") {
    showThreatToast(msg.tier, msg.risk_score, msg.reasons);
    sendResponse({ shown: true });
  }
});

triggerAutoScan();
window.addEventListener("hashchange", () => setTimeout(triggerAutoScan, 400));
window.addEventListener("popstate", () => setTimeout(triggerAutoScan, 400));
setInterval(() => scheduleScan(), 1500);
