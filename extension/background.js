const PROXY_BASE = "http://127.0.0.1:8090";

// Clear stale badge immediately whenever a tab starts navigating to a new URL
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading") {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
});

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
