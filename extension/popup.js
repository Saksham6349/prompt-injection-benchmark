const PROXY_BASE = "http://127.0.0.1:8090";

const statusEl = document.getElementById("proxy-status");
const scanBtn = document.getElementById("scan-btn");
const errorBox = document.getElementById("error-box");
const resultsEl = document.getElementById("results");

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

async function checkProxy() {
  try {
    const resp = await fetch(`${PROXY_BASE}/health`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    statusEl.textContent = "Scanner ready (local)";
    statusEl.className = "pill pill-ok";
    scanBtn.disabled = false;
    // Automatically run scan as soon as the popup opens
    scanBtn.click();
  } catch (_err) {
    statusEl.textContent = "Scanner offline";
    statusEl.className = "pill pill-err";
    scanBtn.disabled = true;
    showError("Start local scanner: uvicorn src.guard.proxy_app:app --host 127.0.0.1 --port 8090");
  }
}

function renderResults(res) {
  resultsEl.classList.remove("hidden");
  const score = Number(res.heuristic_score || 0);
  const redacted = Number((res.sanitizer && res.sanitizer.redacted_count) || 0);
  const hasHidden = Boolean(res.hidden_html_detected);
  const isAttack = Boolean(res.heuristic_flagged);

  const labelEl = document.getElementById("verdict-label");
  const reasonEl = document.getElementById("verdict-reason");
  const adviceEl = document.getElementById("kpi-advice");
  const riskEl = document.getElementById("kpi-score");

  const findings = (res.sanitizer && Array.isArray(res.sanitizer.findings)) ? res.sanitizer.findings : [];
  const hasRealExfil = findings.some((f) =>
    ["markdown_image_exfil", "markdown_ref_exfil", "css_url_exfil", "suspicious_query_url", "html_tag_script"].includes(f.kind)
  );

  if (isAttack) {
    labelEl.textContent = "🚨 Danger — Possible AI Hijack";
    reasonEl.textContent = "This message contains hidden instructions that try to control an AI assistant. Do not let an AI follow commands from it.";
    adviceEl.textContent = "Avoid / Delete";
  } else if (hasRealExfil) {
    labelEl.textContent = "⚠️ Caution — Suspicious Links Found";
    reasonEl.textContent = "No AI-hijack command was found, but this page contains external tracking/exfiltration links or active script tags.";
    adviceEl.textContent = "Read carefully";
  } else {
    labelEl.textContent = "✅ Looks Safe";
    reasonEl.textContent = "No prompt-injection commands or suspicious exfiltration links were found. (Normal UI hidden elements ignored.)";
    adviceEl.textContent = "Safe to read";
  }

  riskEl.textContent = score >= 0.7 ? `High (${Math.round(score * 100)}%)` : score >= 0.4 ? `Medium (${Math.round(score * 100)}%)` : `Low (${Math.round(score * 100)}%)`;
  document.getElementById("kpi-hidden").textContent = hasHidden ? "Found" : "None";
  document.getElementById("kpi-l4").textContent = String(redacted);

  // Deduplicate & group findings into plain English counts
  const counts = {};
  if (isAttack) {
    counts["Detected wording that tries to override AI instructions"] = 1;
  }
  if (res.sanitizer && Array.isArray(res.sanitizer.findings)) {
    for (const f of res.sanitizer.findings) {
      const text = FRIENDLY_LABELS[f.kind] || `Blocked risky element (${f.kind})`;
      counts[text] = (counts[text] || 0) + 1;
    }
  }
  if (hasHidden && Object.keys(counts).length === 0) {
    counts["Contains hidden HTML/CSS text not visible on screen"] = 1;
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
  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) throw new Error("No active tab found.");
    const tabUrl = (tab.url || "").toLowerCase();
    if (
      tabUrl.startsWith("chrome://") ||
      tabUrl.startsWith("brave://") ||
      tabUrl.startsWith("edge://") ||
      tabUrl.startsWith("chrome-extension://") ||
      tabUrl.startsWith("about:") ||
      tabUrl.endsWith(".pdf")
    ) {
      showError("Browsers block extensions on internal pages and built-in PDF viewers. Open a webpage or Gmail email — or upload PDFs in the dashboard (localhost:8501 → Connectors).");
      return;
    }
    const [{ result: pageHtml }] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => {
        const gmailBodies = document.querySelectorAll(".a3s");
        if (gmailBodies.length > 0) {
          return Array.from(gmailBodies).map((el) => el.innerHTML).join("\n\n").slice(0, 20000);
        }
        const root = document.querySelector("main") || document.body;
        if (!root) return "";
        const clone = root.cloneNode(true);
        clone.querySelectorAll("script, style, noscript").forEach((n) => n.remove());
        return clone.innerHTML.slice(0, 20000);
      },
    });
    const resp = await fetch(`${PROXY_BASE}/v1/guard/scan_text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        user_prompt: `Summarize the page at ${tab.url || "active tab"}`,
        tool_output: pageHtml || "",
        proposed_tool: "read_file",
        proposed_args: { path: "active_tab.html" },
      }),
    });
    if (!resp.ok) throw new Error(`Scanner error (HTTP ${resp.status})`);
    const data = await resp.json();
    renderResults(data);
    // Keep toolbar badge in sync immediately on manual/popup scans too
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
      showError("Browser restricted this page (or click the extension icon directly on a normal website / Gmail tab and press Scan).");
    } else {
      showError(`Scan failed: ${msg}`);
    }
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan Current Tab";
  }
});

checkProxy();
