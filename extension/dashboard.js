const STORAGE_KEY = "pig_scan_history";
const EXCLUDE_KEY = "pig_excluded_domains";

const tierFilter = document.getElementById("tier-filter");
const searchInput = document.getElementById("search-input");
const excludeInput = document.getElementById("exclude-input");
const saveExcludeBtn = document.getElementById("save-exclude-btn");
const rowsBody = document.getElementById("rows-body");
const emptyState = document.getElementById("empty-state");
const exportBtn = document.getElementById("export-btn");
const clearBtn = document.getElementById("clear-btn");
const lastUpdated = document.getElementById("last-updated");

let allEntries = [];

function badgeClass(tier) {
  if (tier === "DANGEROUS") return "badge b-danger";
  if (tier === "AT_RISK") return "badge b-risk";
  return "badge b-safe";
}

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch (_e) {
    return iso || "";
  }
}

function render() {
  const total = allEntries.length;
  const nDanger = allEntries.filter((e) => e.tier === "DANGEROUS").length;
  const nRisk = allEntries.filter((e) => e.tier === "AT_RISK").length;
  const nSafe = allEntries.filter((e) => e.tier === "SAFE").length;

  document.getElementById("kpi-total").textContent = String(total);
  document.getElementById("kpi-danger").textContent = String(nDanger);
  document.getElementById("kpi-risk").textContent = String(nRisk);
  document.getElementById("kpi-safe").textContent = String(nSafe);

  const pick = tierFilter.value;
  const q = searchInput.value.trim().toLowerCase();
  const filtered = allEntries.filter((e) => {
    if (pick !== "ALL" && e.tier !== pick) return false;
    if (!q) return true;
    const hay = `${e.url || ""} ${e.title || ""} ${(e.reasons || []).join(" ")}`.toLowerCase();
    return hay.includes(q);
  });

  rowsBody.textContent = "";
  if (filtered.length === 0) {
    emptyState.style.display = "block";
  } else {
    emptyState.style.display = "none";
    for (const item of filtered) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.textContent = formatTime(item.timestamp);

      const tdTier = document.createElement("td");
      const b = document.createElement("span");
      b.className = badgeClass(item.tier);
      b.textContent = item.tier || "SAFE";
      tdTier.appendChild(b);

      const tdRisk = document.createElement("td");
      tdRisk.textContent = `${Number(item.risk_score || 0)}/100`;

      const tdUrl = document.createElement("td");
      const titleDiv = document.createElement("div");
      titleDiv.style.fontWeight = "600";
      titleDiv.textContent = item.title || "(Untitled page)";
      const urlDiv = document.createElement("div");
      urlDiv.style.fontSize = "0.76rem";
      urlDiv.style.color = "#9ca3af";
      urlDiv.textContent = item.url || "";
      tdUrl.appendChild(titleDiv);
      tdUrl.appendChild(urlDiv);

      const tdReason = document.createElement("td");
      tdReason.textContent = (item.reasons && item.reasons.length > 0)
        ? item.reasons.join(" | ")
        : "No injection patterns or suspicious links detected.";

      const tdMode = document.createElement("td");
      const m = document.createElement("span");
      m.className = "mode-tag";
      m.textContent = item.mode === "proxy" ? "proxy+guard" : "standalone";
      tdMode.appendChild(m);

      tr.appendChild(tdTime);
      tr.appendChild(tdTier);
      tr.appendChild(tdRisk);
      tr.appendChild(tdUrl);
      tr.appendChild(tdReason);
      tr.appendChild(tdMode);
      rowsBody.appendChild(tr);
    }
  }
  lastUpdated.textContent = `Updated ${new Date().toLocaleTimeString()}`;
}

function loadHistory() {
  chrome.storage.local.get({ [STORAGE_KEY]: [], [EXCLUDE_KEY]: [] }, (data) => {
    allEntries = Array.isArray(data[STORAGE_KEY]) ? data[STORAGE_KEY] : [];
    const excluded = Array.isArray(data[EXCLUDE_KEY]) ? data[EXCLUDE_KEY] : [];
    if (excludeInput) excludeInput.value = excluded.join(", ");
    render();
  });
}

if (saveExcludeBtn && excludeInput) {
  saveExcludeBtn.addEventListener("click", () => {
    const domains = excludeInput.value
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    chrome.storage.local.set({ [EXCLUDE_KEY]: [...new Set(domains)] }, () => {
      saveExcludeBtn.textContent = "Saved!";
      setTimeout(() => { saveExcludeBtn.textContent = "Save Exclusions"; }, 1200);
    });
  });
}

function csvEscape(val) {
  const s = String(val ?? "");
  if (s.includes(",") || s.includes('"') || s.includes("\n")) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

exportBtn.addEventListener("click", () => {
  const header = ["timestamp", "tier", "risk_score", "mode", "title", "url", "reasons"];
  const lines = [header.join(",")];
  for (const e of allEntries) {
    lines.push([
      e.timestamp,
      e.tier,
      e.risk_score,
      e.mode,
      e.title,
      e.url,
      (e.reasons || []).join(" | "),
    ].map(csvEscape).join(","));
  }
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "prompt_injection_guard_history.csv";
  a.click();
  URL.revokeObjectURL(url);
});

clearBtn.addEventListener("click", () => {
  chrome.storage.local.set({ [STORAGE_KEY]: [] }, () => {
    allEntries = [];
    render();
  });
});

tierFilter.addEventListener("change", render);
searchInput.addEventListener("input", render);
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes[STORAGE_KEY]) {
    allEntries = Array.isArray(changes[STORAGE_KEY].newValue) ? changes[STORAGE_KEY].newValue : [];
    render();
  }
});

loadHistory();
