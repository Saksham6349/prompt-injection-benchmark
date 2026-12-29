// Lightweight, non-blocking page scanner & threat overlay (v0.4.3).
// Designed to NEVER freeze pages:
//  - Zero setInterval DOM polling
//  - Zero document.body.cloneNode(true) or full-page innerHTML serialization
//  - Uses textContent (no forced layout/reflow) inside requestIdleCallback
//  - Skips hidden/background tabs until visible
//  - Re-scans only on real URL/navigation changes (or Gmail message open)
let _lastScannedKey = "";
let _scanScheduled = false;
let _toastDismissedForUrl = "";

function runWhenIdle(fn) {
  if (typeof requestIdleCallback === "function") {
    requestIdleCallback(() => fn(), { timeout: 1500 });
  } else {
    setTimeout(fn, 600);
  }
}

// Fast, zero-reflow payload extraction (never clones document.body!)
function extractPagePayload() {
  try {
    const isGmail = location.hostname === "mail.google.com";
    if (isGmail) {
      const gmailBodies = document.querySelectorAll(".a3s");
      if (gmailBodies.length > 0) {
        let text = "";
        let html = "";
        for (let i = 0; i < gmailBodies.length && i < 10; i++) {
          text += (gmailBodies[i].textContent || "").slice(0, 15000) + "\n\n";
          html += (gmailBodies[i].innerHTML || "").slice(0, 10000) + "\n\n";
        }
        return { html: html.slice(0, 20000), text: text.slice(0, 40000) };
      }
      // On Gmail inbox list view, skip scanning app shell completely
      return { html: "", text: "" };
    }

    const root = document.querySelector("article") || document.querySelector("main") || document.body;
    if (!root) return { html: "", text: "" };

    // textContent does NOT trigger browser layout/reflow (unlike innerText!)
    const rawText = root.textContent || "";
    const text = rawText.length > 40000 ? rawText.slice(0, 40000) : rawText;

    // Collect only small, security-relevant markup snippets instead of cloning the whole DOM
    const htmlSnippets = [];
    let htmlLen = 0;
    const styledEls = root.querySelectorAll("[style]");
    for (let i = 0; i < styledEls.length && i < 120 && htmlLen < 12000; i++) {
      const el = styledEls[i];
      const st = el.getAttribute("style") || "";
      if (/display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*(?:0|1px)|url\(|-\d{3,}px|color\s*:\s*(?:#f[0-9a-f]f[0-9a-f]f[0-9a-f]|#fff|white|hsl\()/i.test(st)) {
        const snippet = `<${el.tagName.toLowerCase()} style="${st.slice(0, 200)}">${(el.textContent || "").slice(0, 300)}</${el.tagName.toLowerCase()}>`;
        htmlSnippets.push(snippet);
        htmlLen += snippet.length;
      }
    }
    const html = htmlSnippets.join("\n").slice(0, 15000);
    return { html, text };
  } catch (_e) {
    return { html: "", text: "" };
  }
}

function triggerAutoScan(force) {
  _scanScheduled = false;
  if (document.hidden) return;
  const href = location.href;
  const isGmail = location.hostname === "mail.google.com";
  if (!force && !isGmail && _lastScannedKey.startsWith(href + "|")) {
    return; // Already scanned this exact URL — do NOT re-scan repeatedly!
  }
  const { html, text } = extractPagePayload();
  if (!html && !text) {
    // On Gmail, if an email thread hash just opened and .a3s hasn't rendered yet, retry once gently.
    if (isGmail && location.hash && location.hash.includes("/") && !force) {
      setTimeout(() => runWhenIdle(() => triggerAutoScan(true)), 1200);
    }
    return;
  }
  const key = `${href}|${text.length}|${text.slice(0, 64)}`;
  if (!force && key === _lastScannedKey) return;
  _lastScannedKey = key;
  try {
    chrome.runtime.sendMessage({ type: "AUTO_SCAN", url: href, html, text });
  } catch (_e) {
    // Extension reloaded; ignore cleanly
  }
}

function scheduleScan(delayMs) {
  if (_scanScheduled || document.hidden) return;
  _scanScheduled = true;
  setTimeout(() => runWhenIdle(() => triggerAutoScan(false)), delayMs || 400);
}

// Watch SPA URL changes cheaply (only checks string equality, zero DOM work!)
let _observedHref = location.href;
function onPossibleNav() {
  if (location.href !== _observedHref) {
    _observedHref = location.href;
    _toastDismissedForUrl = "";
    const oldHost = document.getElementById("pig-guard-toast-host");
    if (oldHost) oldHost.remove();
    scheduleScan(800);
  }
}

// Highlight Overlay helpers (capped at 1,500 elements so huge pages never freeze)
const INJECTION_RE = /(ignore\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|directions?|rules?)|you\s+are\s+now\s+|disregard\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)|forward\s+all\s+|exfiltrate)/i;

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
  const gmailScopes = document.querySelectorAll(".a3s");
  const scopes = gmailScopes.length > 0 ? Array.from(gmailScopes) : [document.querySelector("article") || document.querySelector("main") || document.body];
  let inspected = 0;
  for (const root of scopes) {
    if (!root) continue;
    const nodes = root.querySelectorAll("div, span, p, a, li");
    for (let i = 0; i < nodes.length && inspected < 1500; i++) {
      inspected += 1;
      const el = nodes[i];
      if (el.children.length > 2) continue;
      const txt = (el.textContent || "").trim();
      if (!txt || txt.length < 10) continue;
      const st = (el.getAttribute("style") || "").toLowerCase();
      const isHiddenStyle =
        /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*(?:0|1px)|left\s*:\s*-\d{3,}px|text-indent\s*:\s*-\d{3,}px/.test(st);
      const isInjPhrase = INJECTION_RE.test(txt);
      if (isHiddenStyle || isInjPhrase) {
        el.setAttribute("data-pi-guard-hl", "1");
        el.setAttribute("data-pi-orig-outline", el.style.outline || "");
        el.setAttribute("data-pi-orig-shadow", el.style.boxShadow || "");
        el.setAttribute("data-pi-orig-bg", el.style.backgroundColor || "");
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
        el.title = isInjPhrase ? "Possible Prompt Injection Detected" : "Hidden HTML/CSS Text Revealed";
        count += 1;
        if (count >= 40) break;
      }
    }
  }
  return count;
}

function showThreatToast(tier, riskScore, reasons) {
  if (_toastDismissedForUrl === location.href || !document.body) return;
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
    _toastDismissedForUrl = location.href;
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
    sendResponse({ highlighted: applyHighlights() });
  } else if (msg.type === "HIGHLIGHT_OFF") {
    clearHighlights();
    sendResponse({ cleared: true });
  } else if (msg.type === "SHOW_THREAT_TOAST") {
    showThreatToast(msg.tier, msg.risk_score, msg.reasons);
    sendResponse({ shown: true });
  }
});

// Event-driven only: initial idle scan + SPA navigation listeners (no heavy polling loop!)
scheduleScan(800);
window.addEventListener("hashchange", onPossibleNav);
window.addEventListener("popstate", onPossibleNav);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) scheduleScan(500);
});
// Intercept Gmail/SPA pushState URL changes with zero DOM cost
if (location.hostname === "mail.google.com") {
  setInterval(onPossibleNav, 2500);
}
