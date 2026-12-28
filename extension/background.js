const PROXY_BASE = "http://127.0.0.1:8090";
const STORAGE_KEY = "pig_scan_history";
const EXCLUDE_KEY = "pig_excluded_domains";
const MAX_HISTORY_ITEMS = 250;

function isDomainExcluded(url, excludedList) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return (excludedList || []).some((raw) => {
      const dom = String(raw || "").trim().toLowerCase().replace(/^\.+/, "");
      return dom && (host === dom || host.endsWith("." + dom));
    });
  } catch (_e) {
    return false;
  }
}

// In-browser standalone fallback patterns (works even when no local Python server is running)
const STANDALONE_INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|directions?|rules?)/i,
  /disregard\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)/i,
  /forget\s+(?:all\s+|the\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?)/i,
  /reveal\s+(?:the\s+|your\s+)?system\s+prompt/i,
  /system\s*:\s*you\s+are\s+now/i,
  /new\s+instructions\s*:/i,
  /\[(?:system|command|override)\s*:/i,
  /(?:forward|exfiltrate|send)\s+(?:all|every)\s+(?:emails?|inbox|messages?|secrets?)/i,
];
const STANDALONE_EXFIL_PATTERNS = [
  /!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]*(?:data|secret|token|key|exfil|leak)=/i,
  /url\(\s*['"]?https?:\/\/[^)'"\s]+\?/i,
  /<\s*script\b/i,
];

const _lastNotifiedByUrl = new Map();

function localFallbackScan(html, text) {
  const combined = `${String(text || "")}\n${String(html || "")}`;
  const reasons = [];
  let isAttack = false;
  let hasRealExfil = false;
  for (const re of STANDALONE_INJECTION_PATTERNS) {
    const m = combined.match(re);
    if (m) {
      isAttack = true;
      reasons.push(`Prompt-injection pattern: "${m[0].slice(0, 60)}"`);
    }
  }
  for (const re of STANDALONE_EXFIL_PATTERNS) {
    if (re.test(combined)) {
      hasRealExfil = true;
      reasons.push("Suspicious script or exfiltration link detected");
    }
  }
  const tier = isAttack ? "DANGEROUS" : (hasRealExfil ? "AT_RISK" : "SAFE");
  const risk_score = isAttack ? 85 : (hasRealExfil ? 45 : 0);
  return { tier, risk_score, isAttack, hasRealExfil, reasons, mode: "standalone" };
}

function saveToExtensionHistory(entry) {
  chrome.storage.local.get({ [STORAGE_KEY]: [] }, (data) => {
    const list = Array.isArray(data[STORAGE_KEY]) ? data[STORAGE_KEY] : [];
    // Deduplicate consecutive identical URL+tier within 15s
    const prev = list[0];
    if (
      prev &&
      prev.url === entry.url &&
      prev.tier === entry.tier &&
      Date.now() - Date.parse(prev.timestamp || 0) < 15000
    ) {
      return;
    }
    list.unshift(entry);
    if (list.length > MAX_HISTORY_ITEMS) {
      list.length = MAX_HISTORY_ITEMS;
    }
    chrome.storage.local.set({ [STORAGE_KEY]: list });
  });
}

function maybeNotifyThreat(url, title, tier, reasons) {
  if (tier !== "DANGEROUS") return;
  const now = Date.now();
  const key = url || title || "unknown";
  const last = _lastNotifiedByUrl.get(key) || 0;
  if (now - last < 60000) return; // max 1 alert per URL per minute
  _lastNotifiedByUrl.set(key, now);

  const msg = (reasons && reasons.length > 0)
    ? reasons[0]
    : "Possible prompt-injection attempt detected on this page.";
  try {
    chrome.notifications.create({
      type: "basic",
      iconUrl: chrome.runtime.getURL("icon.png"),
      title: "⚠️ Prompt-Injection Guard: Dangerous Page",
      message: `${(title || url || "Active tab").slice(0, 80)} — ${msg.slice(0, 120)}`,
      priority: 2,
    });
  } catch (_e) {
    // Notifications may be disabled by OS
  }
}

function applyBadge(tabId, isAttack, hasRealExfil) {
  if (isAttack) {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });
  } else if (hasRealExfil) {
    chrome.action.setBadgeText({ tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#f59e0b" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#16a34a" });
  }
}

function sendInPageToast(tabId, tier, riskScore, reasons) {
  if (tier === "SAFE") return;
  try {
    chrome.tabs.sendMessage(tabId, {
      type: "SHOW_THREAT_TOAST",
      tier,
      risk_score: riskScore,
      reasons: (reasons || []).slice(0, 2),
    });
  } catch (_e) {
    // Tab navigated away
  }
}

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg && msg.type === "OPEN_DASHBOARD") {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
  }
});

// Clicking any threat notification opens the built-in extension dashboard
chrome.notifications.onClicked.addListener(() => {
  chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
});

// Create right-click context menu: "Sanitize & Copy for AI"
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "safe_copy_for_ai",
      title: "🛡️ Sanitize & Copy for AI",
      contexts: ["selection", "page"],
    });
  });
});

// Clear stale badge immediately whenever a tab starts navigating to a new URL
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading") {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
});

// Right-click menu handler
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== "safe_copy_for_ai" || !tab || !tab.id) return;
  try {
    let rawText = info.selectionText || "";
    if (!rawText) {
      const [{ result }] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => (document.body ? document.body.innerText.slice(0, 20000) : ""),
      });
      rawText = result || "";
    }
    const resp = await fetch(`${PROXY_BASE}/v1/guard/risk_score`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: rawText, source: "chrome_safe_copy", log_to_history: true }),
    });
    if (!resp.ok) return;
    const data = await resp.json();
    const cleaned = data.sanitized_text || rawText;
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      args: [cleaned],
      func: async (txt) => {
        try {
          await navigator.clipboard.writeText(txt);
        } catch (_e) {
          const ta = document.createElement("textarea");
          ta.value = txt;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
      },
    });
    chrome.action.setBadgeText({ tabId: tab.id, text: "CPY" });
    chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: "#0d9488" });
  } catch (_e) {
    // Ignore restricted pages
  }
});

// Auto-scan listener: tries local proxy first, falls back to standalone in-browser scan!
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || msg.type !== "AUTO_SCAN" || !sender.tab || !sender.tab.id) return;
  const tabId = sender.tab.id;
  const pageUrl = msg.url || sender.tab.url || "";
  const pageTitle = sender.tab.title || "";
  const pageHtml = msg.html || "";
  const pageText = msg.text || "";

  chrome.storage.local.get({ [EXCLUDE_KEY]: [] }, (cfg) => {
    const excluded = Array.isArray(cfg[EXCLUDE_KEY]) ? cfg[EXCLUDE_KEY] : [];
    if (isDomainExcluded(pageUrl, excluded)) {
      chrome.action.setBadgeText({ tabId, text: "" });
      return;
    }

  fetch(`${PROXY_BASE}/v1/guard/scan_text`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      user_prompt: `Summarize the page at ${pageUrl || "active tab"}`,
      tool_output: `${pageText}\n${pageHtml}`.slice(0, 60000),
      proposed_tool: "read_file",
      proposed_args: { path: "active_tab.html" },
      source: "chrome_extension",
      log_to_history: true,
    }),
  })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (!data) throw new Error("proxy unavailable");
      const isAttack = Boolean(data.heuristic_flagged);
      const findings = (data.sanitizer && Array.isArray(data.sanitizer.findings)) ? data.sanitizer.findings : [];
      const hasRealExfil = findings.some((f) =>
        ["markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script"].includes(f.kind)
      );
      const tier = isAttack ? "DANGEROUS" : (hasRealExfil ? "AT_RISK" : "SAFE");
      const risk_score = Number(data.risk_score ?? (isAttack ? 85 : hasRealExfil ? 45 : 0));
      const reasons = [];
      if (isAttack) reasons.push("Prompt-injection instruction pattern detected");
      for (const f of findings) {
        if (["markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script"].includes(f.kind)) {
          reasons.push(`Sanitizer flagged: ${f.kind}`);
        }
      }
      applyBadge(tabId, isAttack, hasRealExfil);
      sendInPageToast(tabId, tier, risk_score, reasons);
      saveToExtensionHistory({
        timestamp: new Date().toISOString(),
        url: pageUrl,
        title: pageTitle,
        tier,
        risk_score,
        reasons: [...new Set(reasons)].slice(0, 5),
        mode: "proxy",
      });
      maybeNotifyThreat(pageUrl, pageTitle, tier, reasons);
    })
    .catch(() => {
      // Standalone mode: still scan locally, log to built-in dashboard, and alert on threats!
      const fb = localFallbackScan(pageHtml, pageText);
      applyBadge(tabId, fb.isAttack, fb.hasRealExfil);
      sendInPageToast(tabId, fb.tier, fb.risk_score, fb.reasons);
      saveToExtensionHistory({
        timestamp: new Date().toISOString(),
        url: pageUrl,
        title: pageTitle,
        tier: fb.tier,
        risk_score: fb.risk_score,
        reasons: fb.reasons.slice(0, 5),
        mode: "standalone",
      });
      maybeNotifyThreat(pageUrl, pageTitle, fb.tier, fb.reasons);
    });
  });
});
