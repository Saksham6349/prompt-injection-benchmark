const PROXY_BASE = "http://127.0.0.1:8090";

const statusEl = document.getElementById("proxy-status");
const scanBtn = document.getElementById("scan-btn");
const dashBtn = document.getElementById("dash-btn");
const hlBtn = document.getElementById("hl-btn");

if (dashBtn) {
  dashBtn.addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
  });
}
const safeCopyBtn = document.getElementById("safecopy-btn");
const actionMsg = document.getElementById("action-msg");
const errorBox = document.getElementById("error-box");
const resultsEl = document.getElementById("results");

let _hlActive = false;
let _proxyOnline = false;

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
const STANDALONE_EXFIL_RULES = [
  { kind: "markdown_image_exfil", re: /!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]*(?:data|secret|token|key|exfil|leak)=/i },
  { kind: "css_url_exfil", re: /url\(\s*['"]?https?:\/\/[^)'"\s]+\?/i },
  { kind: "html_tag_script", re: /<\s*script\b/i },
  { kind: "html_comment", re: /<!--[\s\S]*?-->/ },
  { kind: "zero_width_obfuscation", re: /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/ },
];

function localPopupScan(html) {
  const txt = String(html || "");
  let isAttack = false;
  const findings = [];
  for (const re of STANDALONE_INJECTION_PATTERNS) {
    if (re.test(txt)) {
      isAttack = true;
      break;
    }
  }
  for (const rule of STANDALONE_EXFIL_RULES) {
    if (rule.re.test(txt)) findings.push({ kind: rule.kind });
  }
  const hasRealExfil = findings.some((f) =>
    ["markdown_image_exfil", "css_url_exfil", "html_tag_script"].includes(f.kind)
  );
  const riskScore = isAttack ? 85 : (hasRealExfil ? 45 : 0);
  return {
    heuristic_score: isAttack ? 0.85 : (hasRealExfil ? 0.45 : 0.0),
    heuristic_flagged: isAttack,
    hidden_html_detected: /style\s*=\s*['"][^'"]*(?:display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*[01]px)/i.test(txt),
    risk_score: riskScore,
    sanitizer: { redacted_count: findings.length, findings },
  };
}

function localSafeClean(rawText) {
  let txt = String(rawText || "");
  let count = 0;
  const steps = [
    /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g,
    /<!--[\s\S]*?-->/g,
    /<\s*script\b[^>]*>[\s\S]*?<\/\s*script\s*>/gi,
    /!\[[^\]]*\]\(https?:\/\/[^)\s]+\)/gi,
  ];
  for (const re of steps) {
    const matches = txt.match(re);
    if (matches) {
      count += matches.length;
      txt = txt.replace(re, "");
    }
  }
  return { cleaned: txt.trim(), count };
}

const FRIENDLY_LABELS = {
  zero_width_obfuscation: "Invisible characters used to disguise words",
  hidden_html_css: "Invisible text hidden using CSS (tiny/white/off-screen)",
  html_comment: "Hidden comment tucked inside the HTML",
  markdown_image_exfil: "Hidden image link that can leak data when loaded",
  markdown_ref_exfil: "Hidden external image link that can leak data",
  css_url_exfil: "External tracking image/style link blocked",
  suspicious_query_url: "Suspicious link carrying hidden data in its URL",
  html_tag_script: "Embedded script tag blocked",
  html_tag_iframe: "Embedded external frame blocked",
  html_tag_img: "External image tag removed",
};

function showError(msg) {
  errorBox.textContent = msg;
  errorBox.classList.remove("hidden");
}

function clearError() {
  errorBox.textContent = "";
  errorBox.classList.add("hidden");
}

function isRestrictedUrl(url) {
  const u = (url || "").toLowerCase();
  return (
    u.startsWith("chrome://") ||
    u.startsWith("brave://") ||
    u.startsWith("edge://") ||
    u.startsWith("chrome-extension://") ||
    u.startsWith("about:") ||
    u.endsWith(".pdf")
  );
}

async function checkProxy() {
  // Always enable standalone controls immediately (works with zero Python server!)
  scanBtn.disabled = false;
  hlBtn.disabled = false;
  safeCopyBtn.disabled = false;
  try {
    const resp = await fetch(`${PROXY_BASE}/health`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    _proxyOnline = true;
    statusEl.textContent = "Scanner ready (live sync)";
    statusEl.className = "pill pill-ok";
    clearError();
  } catch (_err) {
    _proxyOnline = false;
    statusEl.textContent = "Standalone mode";
    statusEl.className = "pill pill-wait";
    clearError();
  }
  scanBtn.click();
}

function renderResults(res) {
  resultsEl.classList.remove("hidden");
  const score = Number(res.heuristic_score || 0);
  const redacted = Number((res.sanitizer && res.sanitizer.redacted_count) || 0);
  const hasHidden = Boolean(res.hidden_html_detected);
  const isAttack = Boolean(res.heuristic_flagged);
  const findings = (res.sanitizer && Array.isArray(res.sanitizer.findings)) ? res.sanitizer.findings : [];
  const hasRealExfil = findings.some((f) =>
    ["markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script"].includes(f.kind)
  );

  const labelEl = document.getElementById("verdict-label");
  const reasonEl = document.getElementById("verdict-reason");
  const adviceEl = document.getElementById("kpi-advice");
  const riskEl = document.getElementById("kpi-score");
  const riskPill = document.getElementById("risk-pill");

  riskPill.textContent = `${Number(res.risk_score ?? 0)}/100`;
  if (isAttack) {
    labelEl.textContent = "🚨 Danger — Possible AI Hijack";
    reasonEl.textContent = "Contains hidden instructions that try to control an AI assistant. Click 'Highlight Hidden' to reveal them in red.";
    adviceEl.textContent = "Avoid / Delete";
  } else if (hasRealExfil) {
    labelEl.textContent = "⚠️ Caution — Suspicious Links Found";
    reasonEl.textContent = "No AI-hijack command found, but external tracking/exfiltration links or active script tags were detected.";
    adviceEl.textContent = "Read carefully";
  } else {
    labelEl.textContent = "✅ Looks Safe";
    reasonEl.textContent = "No prompt-injection commands or suspicious exfiltration links were found.";
    adviceEl.textContent = "Safe to read";
  }

  riskEl.textContent = score >= 0.7 ? `High (${Math.round(score * 100)}%)` : score >= 0.4 ? `Medium (${Math.round(score * 100)}%)` : `Low (${Math.round(score * 100)}%)`;
  document.getElementById("kpi-hidden").textContent = hasHidden ? "Found" : "None";
  document.getElementById("kpi-l4").textContent = String(redacted);

  const counts = {};
  if (isAttack) counts["Detected wording that tries to override AI instructions"] = 1;
  for (const f of findings) {
    const text = FRIENDLY_LABELS[f.kind] || `Blocked risky element (${f.kind})`;
    counts[text] = (counts[text] || 0) + 1;
  }

  const findingsCard = document.getElementById("findings-card");
  const listEl = document.getElementById("findings-list");
  listEl.innerHTML = "";
  const entries = Object.entries(counts);
  if (entries.length > 0) {
    for (const [text, n] of entries) {
      const li = document.createElement("li");
      li.textContent = n > 1 ? `${n}× ${text}` : text;
      listEl.appendChild(li);
    }
    findingsCard.classList.remove("hidden");
  } else {
    findingsCard.classList.add("hidden");
  }
}

scanBtn.addEventListener("click", async () => {
  clearError();
  actionMsg.textContent = "";
  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) throw new Error("No active tab found.");
    if (isRestrictedUrl(tab.url)) {
      showError("Browsers block extensions on internal pages and built-in PDF viewers. Open a normal website or Gmail email — or upload PDFs in the dashboard.");
      return;
    }
    const [{ result: payload }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => {
        const gmailBodies = document.querySelectorAll(".a3s");
        if (gmailBodies.length > 0) {
          return {
            html: Array.from(gmailBodies).map((el) => el.innerHTML).join("\n\n").slice(0, 20000),
            text: Array.from(gmailBodies).map((el) => el.innerText || "").join("\n\n").slice(0, 50000),
          };
        }
        const root = document.querySelector("article") || document.querySelector("main") || document.body;
        if (!root) return { html: "", text: "" };
        const text = (root.innerText || "").slice(0, 50000);
        const clone = root.cloneNode(true);
        clone.querySelectorAll("script, style, noscript").forEach((n) => n.remove());
        return { html: clone.innerHTML.slice(0, 20000), text };
      },
    });
    const combinedPayload = `${(payload && payload.text) || ""}\n${(payload && payload.html) || ""}`.slice(0, 60000);
    let data;
    if (_proxyOnline) {
      try {
        const resp = await fetch(`${PROXY_BASE}/v1/guard/scan_text`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            user_prompt: `Summarize the page at ${tab.url || "active tab"}`,
            tool_output: combinedPayload,
            proposed_tool: "read_file",
            proposed_args: { path: "active_tab.html" },
            source: "chrome_extension",
            log_to_history: true,
          }),
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        data = await resp.json();
      } catch (_proxyErr) {
        _proxyOnline = false;
        statusEl.textContent = "Standalone mode";
        statusEl.className = "pill pill-wait";
        data = localPopupScan(combinedPayload);
      }
    } else {
      data = localPopupScan(combinedPayload);
    }
    renderResults(data);

    // Save into built-in extension dashboard (chrome.storage.local)
    const findingsForLog = (data.sanitizer && Array.isArray(data.sanitizer.findings)) ? data.sanitizer.findings : [];
    const hasExfilForLog = findingsForLog.some((f) =>
      ["markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script"].includes(f.kind)
    );
    const tierForLog = data.heuristic_flagged ? "DANGEROUS" : (hasExfilForLog ? "AT_RISK" : "SAFE");
    const reasonsForLog = [];
    if (data.heuristic_flagged) reasonsForLog.push("Prompt-injection instruction pattern detected");
    for (const f of findingsForLog) reasonsForLog.push(FRIENDLY_LABELS[f.kind] || f.kind);
    chrome.storage.local.get({ pig_scan_history: [] }, (store) => {
      const list = Array.isArray(store.pig_scan_history) ? store.pig_scan_history : [];
      list.unshift({
        timestamp: new Date().toISOString(),
        url: tab.url || "",
        title: tab.title || "",
        tier: tierForLog,
        risk_score: Number(data.risk_score || 0),
        reasons: [...new Set(reasonsForLog)].slice(0, 5),
        mode: _proxyOnline ? "proxy" : "standalone",
      });
      if (list.length > 250) list.length = 250;
      chrome.storage.local.set({ pig_scan_history: list });
    });

    const findings = (data.sanitizer && Array.isArray(data.sanitizer.findings)) ? data.sanitizer.findings : [];
    const hasRealExfil = findings.some((f) =>
      ["markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script"].includes(f.kind)
    );
    if (data.heuristic_flagged) {
      chrome.action.setBadgeText({ tabId: tab.id, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: "#ef4444" });
    } else if (hasRealExfil) {
      chrome.action.setBadgeText({ tabId: tab.id, text: "?" });
      chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: "#f59e0b" });
    } else {
      chrome.action.setBadgeText({ tabId: tab.id, text: "OK" });
      chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color: "#16a34a" });
    }
  } catch (err) {
    const msg = String(err.message || err);
    if (msg.includes("Cannot access contents of the page")) {
      showError("Browser restricted this page. Try on a normal website or Gmail tab.");
    } else {
      showError(`Scan failed: ${msg}`);
    }
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan Current Tab";
  }
});

// Toggle glowing red highlight overlay around hidden/injected elements
hlBtn.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id || isRestrictedUrl(tab.url)) return;
  _hlActive = !_hlActive;
  chrome.tabs.sendMessage(tab.id, { type: _hlActive ? "HIGHLIGHT_ON" : "HIGHLIGHT_OFF" }, (resp) => {
    if (chrome.runtime.lastError) {
      actionMsg.textContent = "Refresh this tab once to enable highlight overlay.";
      _hlActive = false;
      return;
    }
    if (_hlActive) {
      hlBtn.textContent = "✖ Clear Highlights";
      actionMsg.textContent = `Highlighted ${(resp && resp.highlighted) || 0} hidden/suspicious block(s) on page.`;
    } else {
      hlBtn.textContent = "🔴 Highlight Hidden";
      actionMsg.textContent = "Highlights cleared.";
    }
  });
});

// Safe-Copy for AI button: sanitizes page text & copies clean version to clipboard
safeCopyBtn.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id || isRestrictedUrl(tab.url)) return;
  safeCopyBtn.disabled = true;
  actionMsg.textContent = "Sanitizing & copying...";
  try {
    const [{ result: rawText }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => (document.body ? document.body.innerText.slice(0, 20000) : ""),
    });
    if (_proxyOnline) {
      const resp = await fetch(`${PROXY_BASE}/v1/guard/risk_score`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: rawText || "", source: "chrome_safe_copy", log_to_history: true }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      await navigator.clipboard.writeText(data.sanitized_text || "");
      actionMsg.textContent = `✅ Safe-copied! Cleaned ${data.redacted_count} risky element(s) (risk ${data.risk_score}/100).`;
    } else {
      const localRes = localSafeClean(rawText || "");
      await navigator.clipboard.writeText(localRes.cleaned);
      actionMsg.textContent = `✅ Safe-copied (standalone)! Cleaned ${localRes.count} risky element(s).`;
    }
  } catch (err) {
    actionMsg.textContent = `Safe-copy failed: ${err.message || err}`;
  } finally {
    safeCopyBtn.disabled = false;
  }
});

checkProxy();
