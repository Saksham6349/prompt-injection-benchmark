const PROXY_BASE = "http://127.0.0.1:8090";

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

// Auto-scan listener (syncs to Dashboard History automatically!)
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || msg.type !== "AUTO_SCAN" || !sender.tab || !sender.tab.id) return;
  const tabId = sender.tab.id;

  fetch(`${PROXY_BASE}/v1/guard/scan_text`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      user_prompt: `Summarize the page at ${msg.url || "active tab"}`,
      tool_output: msg.html || "",
      proposed_tool: "read_file",
      proposed_args: { path: "active_tab.html" },
      source: "chrome_extension",
      log_to_history: true,
    }),
  })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (!data) return;
      const isAttack = Boolean(data.heuristic_flagged);
      const findings = (data.sanitizer && Array.isArray(data.sanitizer.findings)) ? data.sanitizer.findings : [];
      const hasRealExfil = findings.some((f) =>
        ["markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script"].includes(f.kind)
      );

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
    })
    .catch(() => {
      chrome.action.setBadgeText({ tabId, text: "" });
    });
});
