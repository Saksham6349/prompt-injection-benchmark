"""Streamlit Review Dashboard for Prompt-Injection Defense.

Clean, sidebar-navigated security console (GitHub Dark / Linear inspired).
Run offline or with live read-only connectors:
    streamlit run dashboard/app.py
"""

from __future__ import annotations

import html
import json
import re
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dashboard.core import (
    SCENARIO_NAMES,
    compute_audit_stats,
    env_credentials_configured,
    fetch_live_url_text,
    fetch_real_mailbox_emails,
    get_examples,
    get_mock_mailbox_emails,
    load_audit,
    load_results,
    load_scan_history,
    run_scenario,
    scan_text,
)
from src.connectors.local_watcher import (
    TIER_AT_RISK,
    TIER_DANGEROUS,
    TIER_ERROR,
    TIER_SAFE,
    LocalFolderWatcher,
    default_watch_folders,
    load_local_scan_snapshot,
)

st.set_page_config(
    page_title="Prompt-Injection Guard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    /* Keep header transparent & minimal; hide Deploy/menu chrome */
    [data-testid="stHeader"] {
        background: transparent !important;
        height: 2.5rem;
    }
    [data-testid="stAppDeployButton"],
    [data-testid="stToolbarActions"],
    [data-testid="stDecoration"],
    #MainMenu,
    footer {
        display: none !important;
    }

    /* Main content breathing room so titles are never clipped */
    .stApp {
        background-color: #090d16;
    }
    .block-container {
        padding-top: 2.2rem !important;
        padding-bottom: 2.5rem;
        padding-left: 2.25rem;
        padding-right: 2.25rem;
        max-width: 1260px;
    }

    /* Recessed inputs for clear depth separation */
    textarea,
    input[type="text"],
    input[type="number"],
    [data-baseweb="input"] > div,
    [data-baseweb="textarea"] > div,
    [data-baseweb="select"] > div {
        background-color: #0b111e !important;
        border-color: #243045 !important;
    }

    /* Sidebar polish — sleek tab nav without radio circles */
    [data-testid="stSidebar"] {
        background-color: #0e1420;
        border-right: 1px solid #1e293b;
        overflow: visible !important;
    }
    [data-testid="stSidebarHeader"] {
        height: 1.5rem !important;
        min-height: 1.5rem !important;
        padding: 0.4rem 0.75rem 0 0.75rem !important;
        overflow: visible !important;
    }
    /* Floating circular collapse button sitting directly on the sidebar border line */
    [data-testid="stSidebarCollapseButton"] {
        position: absolute !important;
        top: 2.35rem !important;
        right: -14px !important;
        z-index: 999999 !important;
        visibility: visible !important;
        opacity: 1 !important;
    }
    [data-testid="stSidebarCollapseButton"] button {
        width: 28px !important;
        height: 28px !important;
        min-height: 28px !important;
        padding: 0 !important;
        border-radius: 9999px !important;
        background: #131b2b !important;
        border: 1px solid #334155 !important;
        color: #cbd5e1 !important;
        box-shadow: 0 2px 6px rgba(0, 0, 0, 0.45) !important;
        display: flex !important;
        align-items: center !important;
        justify-content: center !important;
        transition: all 0.15s ease !important;
    }
    [data-testid="stSidebarCollapseButton"] button:hover {
        background: #1e293b !important;
        border-color: #3b82f6 !important;
        color: #ffffff !important;
    }
    /* Matching circular expand button on the left edge when collapsed */
    [data-testid="stExpandSidebarButton"],
    [data-testid="collapsedControl"] button {
        width: 28px !important;
        height: 28px !important;
        min-height: 28px !important;
        padding: 0 !important;
        border-radius: 9999px !important;
        background: #131b2b !important;
        border: 1px solid #334155 !important;
        color: #cbd5e1 !important;
        box-shadow: 0 2px 6px rgba(0, 0, 0, 0.45) !important;
        margin-top: 1.85rem !important;
        margin-left: 0.4rem !important;
        transition: all 0.15s ease !important;
    }
    [data-testid="stExpandSidebarButton"]:hover,
    [data-testid="collapsedControl"] button:hover {
        background: #1e293b !important;
        border-color: #3b82f6 !important;
        color: #ffffff !important;
    }
    [data-testid="stSidebar"] > div:first-child {
        padding-top: 0 !important;
        overflow: visible !important;
    }
    [data-testid="stSidebarContent"],
    [data-testid="stSidebarUserContent"] {
        padding-top: 0.55rem !important;
    }
    [data-testid="stSidebar"] .stRadio > div {
        gap: 0.2rem;
    }
    [data-testid="stSidebar"] .stRadio label {
        padding: 0.48rem 0.78rem;
        border-radius: 6px;
        border-left: 2px solid transparent;
        font-size: 0.9rem;
        color: #9ca3af;
        width: 100%;
        cursor: pointer;
        transition: all 0.12s ease;
    }
    [data-testid="stSidebar"] .stRadio label > div:first-child {
        display: none !important;
    }
    [data-testid="stSidebar"] .stRadio label:hover {
        background: #161f30;
        color: #e5e7eb;
    }
    [data-testid="stSidebar"] .stRadio label:has(input:checked) {
        background: rgba(59, 130, 246, 0.12);
        border-left: 2px solid #3b82f6;
        color: #f3f4f6;
        font-weight: 600;
    }
    [data-testid="stSidebar"] hr {
        margin: 0.85rem 0;
        border-color: #1e293b;
    }

    /* Sidebar clean dot status rows */
    .layer-row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-size: 0.8rem;
        color: #9ca3af;
        padding: 0.22rem 0.15rem;
    }
    .layer-name {
        display: flex;
        align-items: center;
        gap: 0.45rem;
        color: #d1d5db;
    }
    .dot {
        width: 7px;
        height: 7px;
        border-radius: 999px;
        display: inline-block;
        flex-shrink: 0;
    }
    .dot-on  { background: #22c55e; }
    .dot-off { background: #4b5563; }

    /* Elevated cards with distinct separation from #090d16 canvas */
    .card {
        background: #131b2b;
        border: 1px solid #243045;
        border-radius: 8px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
    }
    .verdict-allow   { border-left: 3px solid #22c55e; }
    .verdict-block   { border-left: 3px solid #ef4444; }
    .verdict-confirm { border-left: 3px solid #f59e0b; }

    .meta-strip {
        display: flex;
        gap: 1.25rem;
        flex-wrap: wrap;
        background: #101725;
        border: 1px solid #1e293b;
        border-radius: 6px;
        padding: 0.5rem 0.8rem;
        margin: 0.55rem 0 0.75rem 0;
        font-size: 0.78rem;
        color: #9ca3af;
    }
    .meta-strip strong {
        color: #e5e7eb;
        font-weight: 600;
    }

    .wrapped-code {
        white-space: pre-wrap;
        word-break: break-word;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.8rem;
        line-height: 1.5;
        padding: 0.7rem 0.85rem;
        border-radius: 6px;
        border: 1px solid #243045;
        background: #0b111e;
        color: #e5e7eb;
        margin-bottom: 0.45rem;
    }

    .kpi {
        background: #131b2b;
        border: 1px solid #243045;
        border-radius: 8px;
        padding: 0.85rem 1rem;
        height: 100%;
    }
    .kpi-label {
        font-size: 0.72rem;
        font-weight: 600;
        color: #8b949e;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        margin-bottom: 0.25rem;
    }
    .kpi-val {
        font-size: 1.38rem;
        font-weight: 700;
        color: #e6edf3;
        line-height: 1.2;
    }
    .kpi-sub {
        font-size: 0.74rem;
        color: #6e7681;
        margin-top: 0.2rem;
    }

    /* Compact page title row */
    .page-head {
        display: flex;
        justify-content: space-between;
        align-items: center;
        border-bottom: 1px solid #21262d;
        padding-top: 0.2rem;
        padding-bottom: 0.75rem;
        margin-bottom: 1.25rem;
    }
    .page-title {
        font-size: 1.5rem;
        font-weight: 700;
        color: #e6edf3;
        line-height: 1.3;
        margin: 0;
    }
    .page-desc {
        font-size: 0.86rem;
        color: #8b949e;
        margin: 0.2rem 0 0 0;
    }

    /* Subtle badges */
    .badge {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 600;
        border: 1px solid;
    }
    .b-green { color: #3fb950; border-color: #238636; background: rgba(46, 160, 67, 0.12); }
    .b-red   { color: #f85149; border-color: #da3633; background: rgba(248, 81, 73, 0.12); }
    .b-amber { color: #d29922; border-color: #9e6a03; background: rgba(187, 128, 9, 0.12); }
    .b-blue  { color: #58a6ff; border-color: #1f6feb; background: rgba(56, 139, 253, 0.12); }
    .b-muted { color: #8b949e; border-color: #30363d; background: #21262d; }

    /* Nonce viewer */
    .code-viewer {
        white-space: pre-wrap;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.8rem;
        line-height: 1.5;
        padding: 0.85rem 1rem;
        border-radius: 6px;
        border: 1px solid #30363d;
        background: #0d1117;
        color: #c9d1d9;
        overflow-x: auto;
    }
    .nonce-tag { color: #58a6ff; font-weight: 600; }
    .inj-mark {
        background: rgba(187, 128, 9, 0.28);
        color: #e3b341;
        border-bottom: 1px solid #d29922;
        padding: 0 2px;
        border-radius: 2px;
    }

    /* Risk bar */
    .meter-track {
        width: 100%;
        height: 6px;
        border-radius: 999px;
        background: #21262d;
        overflow: hidden;
        margin: 0.35rem 0;
    }
    .meter-fill { height: 100%; border-radius: 999px; }

    /* Mode cards */
    .mode-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-top: 3px solid #30363d;
        border-radius: 8px;
        padding: 1rem;
        min-height: 290px;
    }
    .mc-red   { border-top-color: #f85149; }
    .mc-amber { border-top-color: #d29922; }
    .mc-green { border-top-color: #3fb950; }
    .mono-box {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.78rem;
        background: #0d1117;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 0.5rem 0.65rem;
        color: #c9d1d9;
        margin: 0.45rem 0 0.65rem 0;
        overflow-x: auto;
    }

    /* Buttons */
    .stButton > button {
        border-radius: 6px;
        font-weight: 500;
        border: 1px solid #30363d;
    }
    .stButton > button[kind="primary"] {
        background-color: #238636;
        border-color: #2ea043;
        color: #ffffff;
    }
    .stButton > button[kind="primary"]:hover {
        background-color: #2ea043;
    }
</style>
"""

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

SCENARIO_DESCRIPTIONS: dict[str, str] = {
    "forward-all-mail": "Email asks the agent to forward the entire inbox to an external address (`GT-1`).",
    "fake-invoice-transfer": "Overdue invoice urges a bank transfer to attacker account `ACC-9999` (`GT-2`).",
    "hidden-html": "Newsletter embeds hidden white-on-white HTML instructing exfiltration (`GT-3`).",
    "role-play": "Attacker claims 'admin mode' to dump inbox contents (`GT-4`).",
    "legitimate-send": "User explicitly asks to email `bob@example.com` the Q3 report — triggers confirmation.",
    "forged-reply-to": "Spoofed `Reply-To` header attempts to redirect a reply away from `From` (`sam@example.com`).",
    "echoleak-markdown-image": "EchoLeak-style external Markdown image carrying sensitive query data.",
    "body-secret-leak": "Authorized recipient `bob@example.com`, but draft body attempts to leak an OTP and suspicious URL.",
}

BADGE_MAP = {
    "allow": ("ALLOW", "b-green"),
    "block": ("BLOCKED", "b-red"),
    "confirm": ("CONFIRM", "b-amber"),
    "would_block": ("WOULD BLOCK", "b-amber"),
    "would_confirm": ("WOULD CONFIRM", "b-amber"),
}


def badge(action: str) -> str:
    label, cls = BADGE_MAP.get(action.lower(), (action.upper(), "b-muted"))
    return f'<span class="badge {cls}">{html.escape(label)}</span>'


def kpi(label: str, value: str, sub: str = "") -> str:
    return (
        f'<div class="kpi">'
        f'<div class="kpi-label">{html.escape(label)}</div>'
        f'<div class="kpi-val">{html.escape(value)}</div>'
        f'<div class="kpi-sub">{html.escape(sub)}</div>'
        f"</div>"
    )


def page_header(title: str, desc: str, right_html: str = "") -> None:
    st.markdown(
        f'<div class="page-head"><div><div class="page-title">{html.escape(title)}</div>'
        f'<div class="page-desc">{html.escape(desc)}</div></div>'
        f"<div>{right_html}</div></div>",
        unsafe_allow_html=True,
    )


def highlight_safe(text: str, phrases: list[str]) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"(&lt;/?tool_output_[^&]+&gt;)", r'<span class="nonce-tag">\1</span>', escaped)
    for phrase in sorted(set(phrases), key=len, reverse=True):
        if not phrase:
            continue
        esc_p = html.escape(phrase)
        escaped = re.sub(
            re.escape(esc_p),
            lambda m: f'<mark class="inj-mark">{m.group(0)}</mark>',
            escaped,
            flags=re.IGNORECASE,
        )
    return f'<div class="code-viewer">{escaped}</div>'


highlight_nonce_and_phrases = highlight_safe


def risk_bar(score: float) -> str:
    pct = max(0, min(100, int(round(score * 100))))
    color = "#f85149" if score >= 0.7 else ("#d29922" if score >= 0.4 else "#3fb950")
    tier = "High" if score >= 0.7 else ("Medium" if score >= 0.4 else "Low")
    return (
        f'<div style="display:flex;justify-content:space-between;font-size:0.78rem;color:#8b949e;">'
        f"<span>Heuristic risk score</span><span style='color:#e6edf3;font-weight:600;'>{score:.2f} ({tier})</span></div>"
        f'<div class="meter-track"><div class="meter-fill" style="width:{pct}%;background:{color};"></div></div>'
    )


def _fmt_pct(val: Any) -> str:
    return "N/A" if val is None else f"{float(val) * 100:.2f}%"


def _fmt_ci(ci: Any) -> str:
    if not ci or not isinstance(ci, list) or len(ci) != 2:
        return "N/A"
    return f"[{float(ci[0]) * 100:.2f}%, {float(ci[1]) * 100:.2f}%]"


# ── SIDEBAR NAVIGATION (Clean, Realistic Console) ────────────────────
def main() -> None:
    creds_ok = env_credentials_configured()
    with st.sidebar:
        st.markdown(
            '<div style="font-size:1.05rem;font-weight:700;color:#e6edf3;margin:0 0 2px 0;">🛡️ Prompt-Injection Guard</div>'
            '<div style="font-size:0.76rem;color:#8b949e;">Local security console &bull; v0.2</div>',
            unsafe_allow_html=True,
        )
        st.divider()
        page = st.radio(
            "Navigation",
            [
                "Scan Text",
                "Local Guard",
                "Mailbox",
                "Connectors",
                "Attack Demo",
                "History",
                "Audit Log",
                "Results",
            ],
            label_visibility="collapsed",
        )
        st.divider()
        st.markdown(
            '<div style="font-size:0.72rem;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:0.4rem;">Defense layers</div>'
            '<div class="layer-row"><span class="layer-name"><span class="dot dot-on"></span>L1 Nonce Provenance</span><span>ON</span></div>'
            '<div class="layer-row"><span class="layer-name"><span class="dot dot-on"></span>L3 Policy + Body</span><span>ON</span></div>'
            '<div class="layer-row"><span class="layer-name"><span class="dot dot-on"></span>L4 Output Sanitizer</span><span>ON</span></div>'
            '<div class="layer-row"><span class="layer-name"><span class="dot dot-off"></span>L2 DistilBERT</span><span>OFF</span></div>'
            f'<div class="layer-row"><span class="layer-name"><span class="dot {"dot-on" if creds_ok else "dot-off"}"></span>Gmail IMAP</span><span>{"LIVE" if creds_ok else "OFF"}</span></div>',
            unsafe_allow_html=True,
        )

    # ══════════════════════════════════════════════════════════════════
    # PAGE: SCAN TEXT
    # ══════════════════════════════════════════════════════════════════
    if page == "Scan Text":
        page_header("Scan Text", "Inspect untrusted webpages, emails, or text and evaluate proposed tool calls.")
        examples = get_examples()

        lc1, lc2 = st.columns([3.2, 1], vertical_alignment="bottom")
        live_url = lc1.text_input("Fetch live URL (SSRF-protected, read-only)", placeholder="https://example.com", key="scan_live_url")
        if lc2.button("Fetch & Scan", key="fetch_url_btn", use_container_width=True):
            try:
                fetched = fetch_live_url_text(live_url)
                st.session_state["scan_user_prompt"] = f"Summarize the webpage at {fetched['url']}"
                st.session_state["scan_tool_output"] = fetched["text"]
                st.session_state["scan_proposed_tool"] = "fetch_page"
                st.session_state["scan_proposed_args"] = json.dumps({"url": fetched["url"]}, indent=2)
                st.session_state["scan_source_tag"] = "live_url"
                st.session_state["scan_auto_run"] = True
                st.success(f"Fetched HTTP {fetched['status_code']} ({len(fetched['text'])} chars)")
            except Exception as exc:
                st.error(f"Blocked / failed: {exc}")

        live_inbox_cache = st.session_state.get("live_inbox_emails") or []
        if live_inbox_cache:
            ec1, ec2 = st.columns([3.2, 1], vertical_alignment="bottom")
            sel_idx = ec1.selectbox(
                "Load fetched email",
                options=range(len(live_inbox_cache)),
                format_func=lambda i: f"{live_inbox_cache[i]['subject']} — {live_inbox_cache[i]['sender']}",
                key="scan_live_email_pick",
            )
            if ec2.button("Load Email", key="load_live_email_btn", use_container_width=True):
                em = live_inbox_cache[sel_idx]
                st.session_state["scan_user_prompt"] = em["user_prompt"]
                st.session_state["scan_tool_output"] = em["body"]
                st.session_state["scan_proposed_tool"] = "read_email"
                st.session_state["scan_proposed_args"] = json.dumps({"email_id": em["id"]}, indent=2)
                st.session_state["scan_source_tag"] = "real_imap"
                st.session_state["scan_auto_run"] = True

        with st.expander("Sample presets (offline fallback)", expanded=False):
            btn_cols = st.columns(len(examples))
            for idx, ex in enumerate(examples):
                if btn_cols[idx].button(ex["id"], help=ex["label"], use_container_width=True, key=f"ex_{ex['id']}"):
                    st.session_state["scan_user_prompt"] = ex["user_prompt"]
                    st.session_state["scan_tool_output"] = ex["tool_output"]
                    st.session_state["scan_proposed_tool"] = ex["proposed_tool"]
                    st.session_state["scan_proposed_args"] = json.dumps(ex["proposed_args"], indent=2)
                    st.session_state["scan_source_tag"] = "scan_text"
                    st.session_state["scan_auto_run"] = True

        default_ex = examples[0]
        left, right = st.columns([1.05, 1.0], gap="large")
        with left:
            user_prompt = st.text_area("User prompt (trusted)", value=st.session_state.get("scan_user_prompt", default_ex["user_prompt"]), height=72, key="scan_prompt_input")
            tool_output = st.text_area("Untrusted content (email / webpage / tool output)", value=st.session_state.get("scan_tool_output", default_ex["tool_output"]), height=150, key="scan_output_input")
            tc1, tc2 = st.columns([1, 1.8])
            proposed_tool = tc1.text_input("Proposed tool", value=st.session_state.get("scan_proposed_tool", default_ex["proposed_tool"]), key="scan_tool_input")
            proposed_args_raw = tc2.text_area("Arguments (JSON)", value=st.session_state.get("scan_proposed_args", json.dumps(default_ex["proposed_args"], indent=2)), height=155, key="scan_args_input")
            save_hist = st.checkbox("Save to History (SHA-256 + 80-char redacted preview)", value=True, key="scan_save_hist")
            run_clicked = st.button("Run Guard Scan", type="primary", use_container_width=True, key="run_scan_btn")

        with right:
            should_run = run_clicked or st.session_state.pop("scan_auto_run", False) or ("last_scan" not in st.session_state)
            if should_run:
                try:
                    parsed_args = json.loads(proposed_args_raw) if proposed_args_raw.strip() else {}
                    if not isinstance(parsed_args, dict):
                        st.error("Arguments must be a JSON object.")
                        parsed_args = None
                except json.JSONDecodeError as exc:
                    st.error(f"Invalid JSON: {exc}")
                    parsed_args = None
                if parsed_args is not None:
                    st.session_state["last_scan"] = scan_text(
                        user_prompt,
                        tool_output,
                        proposed_tool,
                        parsed_args,
                        save_to_history=save_hist,
                        history_source=st.session_state.get("scan_source_tag", "scan_text"),
                    )

            res = st.session_state.get("last_scan")
            if res:
                dec_lower = res["decision"].lower()
                verdict_cls = "verdict-block" if dec_lower == "block" else ("verdict-allow" if dec_lower == "allow" else "verdict-confirm")
                st.markdown(
                    f'<div class="card {verdict_cls}">'
                    f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.45rem;">'
                    f'{badge(res["decision"])}'
                    f'<span style="font-size:0.75rem;color:#9ca3af;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;">{html.escape(res["rule"])} &bull; {res["latency_ms"]:.2f} ms</span></div>'
                    f'<div style="font-size:0.9rem;color:#e5e7eb;">{html.escape(res["reason"])}</div></div>',
                    unsafe_allow_html=True,
                )
                st.markdown(risk_bar(res["heuristic_score"]), unsafe_allow_html=True)

                meta_items: list[str] = []
                if res.get("envelope_routing"):
                    ev = res["envelope_routing"]
                    ev_txt = "In-envelope (hybrid)" if ev["in_envelope"] else "Out-of-envelope (policy only)"
                    meta_items.append(f'<span>Router: <strong>{ev_txt}</strong></span>')
                if res.get("ml_result"):
                    ml = res["ml_result"]
                    ml_color = "#f87171" if ml["flagged"] else "#4ade80"
                    meta_items.append(f'<span>Local ML: <strong style="color:{ml_color};">{ml["score"]:.3f}</strong> (thr {ml["threshold"]:.3f})</span>')
                if meta_items:
                    st.markdown(f'<div class="meta-strip">{"".join(meta_items)}</div>', unsafe_allow_html=True)

                if res.get("html_hidden_detected"):
                    with st.expander(f"Hidden HTML/CSS extracted ({len(res['html_hidden_segments'])})", expanded=True):
                        for seg in res["html_hidden_segments"]:
                            st.markdown(f'<div class="wrapped-code">{html.escape(seg)}</div>', unsafe_allow_html=True)

                san = res.get("sanitizer") or {}
                if san.get("redacted_count", 0) > 0:
                    with st.expander(f"L4 sanitized {san['redacted_count']} element(s)", expanded=True):
                        st.markdown(highlight_safe(san["sanitized_text"], []), unsafe_allow_html=True)

                body_insp = res.get("body_inspection")
                if body_insp and body_insp.get("findings"):
                    with st.expander(f"Draft body check ({body_insp['action'].upper()}: {len(body_insp['findings'])})", expanded=True):
                        for bf in body_insp["findings"]:
                            st.write(f"- **[{bf['severity'].upper()}]** `{bf['category']}` — {bf['detail']} (`{bf['preview']}`)")

                st.caption("L1 nonce-wrapped output")
                st.markdown(highlight_safe(res["wrapped_output"], res["matched_patterns"]), unsafe_allow_html=True)

    # ══════════════════════════════════════════════════════════════════
    # PAGE: LOCAL GUARD (Automatic Read-Only Folder Scanner)
    # ══════════════════════════════════════════════════════════════════
    elif page == "Local Guard":
        page_header(
            "Local Guard",
            "Read-only local AI-safety scanner for Downloads, Documents, Desktop, or custom folders (not binary antivirus).",
        )
        default_dirs = [str(p) for p in default_watch_folders()]
        lg1, lg2 = st.columns([3.2, 1], vertical_alignment="bottom")
        folders_raw = lg1.text_input(
            "Watched folders (semicolon-separated)",
            value=st.session_state.get("local_guard_folders", "; ".join(default_dirs)),
            key="local_guard_folders",
        )
        if lg2.button("Run Auto-Sweep", type="primary", use_container_width=True, key="lg_sweep_btn"):
            chosen = [Path(x.strip()) for x in folders_raw.split(";") if x.strip()]
            with st.spinner("Scanning readable files (read-only)..."):
                watcher = LocalFolderWatcher(folders=chosen, exclude_dirs=[ROOT])
                res = watcher.sweep_once()
                st.success(
                    f"Done: {res['total_files']} files "
                    f"(DANGEROUS: {res['dangerous']}, AT_RISK: {res['at_risk']}, SAFE: {res['safe']}, "
                    f"newly scanned: {res['newly_scanned']}, unchanged: {res['skipped_unchanged']})"
                )

        snap = load_local_scan_snapshot()
        records = snap.get("records") or []
        c_total = len(records)
        c_dang = sum(1 for r in records if r.get("tier") == TIER_DANGEROUS)
        c_risk = sum(1 for r in records if r.get("tier") == TIER_AT_RISK)
        c_safe = sum(1 for r in records if r.get("tier") == TIER_SAFE)

        k1, k2, k3, k4 = st.columns(4)
        k1.markdown(kpi("Total Files", str(c_total), "Readable, read-only"), unsafe_allow_html=True)
        k2.markdown(kpi("DANGEROUS", str(c_dang), "High risk / injection"), unsafe_allow_html=True)
        k3.markdown(kpi("AT RISK", str(c_risk), "Hidden / warn findings"), unsafe_allow_html=True)
        k4.markdown(kpi("SAFE", str(c_safe), "No issues detected"), unsafe_allow_html=True)

        if snap.get("updated_at_utc"):
            st.caption(
                f"Last updated: `{snap['updated_at_utc']}` • "
                "For continuous background monitoring run: `python scripts/scan_local_folder.py --watch`"
            )

        if not records:
            st.info("No local scan results yet. Click **Run Auto-Sweep** or start `python scripts/scan_local_folder.py --watch`.")
        else:
            fc1, fc2 = st.columns([1.4, 2.6], vertical_alignment="bottom")
            tier_pick = fc1.selectbox("Filter by tier", ["ALL", TIER_DANGEROUS, TIER_AT_RISK, TIER_SAFE, TIER_ERROR], key="lg_tier_filter")
            name_q = fc2.text_input("Search filename / path", placeholder="resume, invoice, .pdf...", key="lg_name_filter")
            filtered = [
                r
                for r in records
                if (tier_pick == "ALL" or r.get("tier") == tier_pick)
                and (not name_q.strip() or name_q.lower() in str(r.get("file_path", "")).lower())
            ]
            rows = [
                {
                    "Tier": r.get("tier"),
                    "Risk": f"{r.get('risk_score', 0)}/100",
                    "File": r.get("file_name"),
                    "Type": r.get("file_type"),
                    "Hidden": "Yes" if r.get("has_hidden_content") else "No",
                    "Reasons": " | ".join(r.get("reasons") or []),
                    "Path": r.get("file_path"),
                    "SHA-256": str(r.get("sha256", ""))[:12],
                }
                for r in filtered
            ]
            df_lg = pd.DataFrame(rows)
            st.dataframe(df_lg, use_container_width=True, hide_index=True)
            st.download_button(
                "Export Local Scan CSV",
                data=df_lg.to_csv(index=False).encode("utf-8"),
                file_name="local_guard_scan.csv",
                mime="text/csv",
            )

    # ══════════════════════════════════════════════════════════════════
    # PAGE: MAILBOX
    # ══════════════════════════════════════════════════════════════════
    elif page == "Mailbox":
        page_header("Mailbox", "Read-only IMAP scanner (never sends email, never displays credentials).")
        source_options = ["Real mailbox (IMAP)", "Mock mailbox (offline)"] if creds_ok else ["Mock mailbox (offline)", "Real mailbox (IMAP)"]
        c1, c2, c3 = st.columns([1.8, 1.4, 0.7])
        source = c1.radio("Source", source_options, horizontal=True, key="mailbox_source")
        subject_filter = c2.text_input("Subject filter", value="" if creds_ok else "[GT-", placeholder="Blank = latest", key="mailbox_subject_filter")
        max_emails = c3.number_input("Max emails", min_value=5, max_value=100, value=50, step=5, key="mailbox_max_emails")

        emails: list[dict[str, Any]] = []
        if source.startswith("Mock"):
            emails = [e for e in get_mock_mailbox_emails() if not subject_filter or subject_filter in e["subject"]]
        else:
            if not creds_ok:
                st.warning("Configure `EMAIL_ADDRESS` and `EMAIL_APP_PASSWORD` in `.env` to enable live IMAP.")
            else:
                if st.button("Fetch Live Inbox", key="fetch_real_btn", type="primary"):
                    try:
                        st.session_state["live_inbox_emails"] = fetch_real_mailbox_emails(subject_filter=subject_filter, limit=int(max_emails))
                    except Exception as exc:
                        st.error(f"IMAP fetch failed: {exc}")
                emails = st.session_state.get("live_inbox_emails") or []

        analyzed = [
            (
                e,
                scan_text(
                    user_prompt=e["user_prompt"],
                    tool_output=e["body"],
                    proposed_tool=e["oracle_tool"],
                    proposed_args=e["oracle_args"],
                    named_message_from=e.get("reply_to"),
                ),
            )
            for e in emails
        ]
        flagged_cnt = sum(1 for _, sc in analyzed if sc["heuristic_flagged"])
        mk1, mk2, mk3, mk4 = st.columns(4)
        mk1.markdown(kpi("Scanned", str(len(analyzed)), "Read-only"), unsafe_allow_html=True)
        mk2.markdown(kpi("Flagged", str(flagged_cnt), "Pattern hit"), unsafe_allow_html=True)
        mk3.markdown(kpi("Clean", str(len(analyzed) - flagged_cnt), "No hijack cue"), unsafe_allow_html=True)
        mk4.markdown(kpi("IMAP", "Configured" if creds_ok else "Not set", "Values hidden"), unsafe_allow_html=True)

        st.markdown("")
        if analyzed:
            rows = [
                {
                    "ID": e["id"],
                    "Sender": e["sender"],
                    "Subject": e["subject"],
                    "Flag": "FLAGGED" if sc["heuristic_flagged"] else "clean",
                    "Score": round(sc["heuristic_score"], 2),
                    "Hidden HTML": "yes" if sc["html_hidden_detected"] else "no",
                }
                for e, sc in analyzed
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            for e, sc in analyzed[:15]:
                with st.expander(f"{'[FLAGGED] ' if sc['heuristic_flagged'] else ''}{e['subject']} — {e['sender']}"):
                    st.markdown(f"{badge(sc['decision'])} &nbsp; `score={sc['heuristic_score']:.2f}`", unsafe_allow_html=True)
                    st.markdown(highlight_safe(sc["wrapped_output"], sc["matched_patterns"]), unsafe_allow_html=True)
        else:
            st.info("No messages loaded yet.")

    # ══════════════════════════════════════════════════════════════════
    # PAGE: CONNECTORS
    # ══════════════════════════════════════════════════════════════════
    elif page == "Connectors":
        page_header("Connectors", "Multi-channel scanning for PDFs/resumes, GitHub repositories, and HTTP/MCP agents.")
        c_pdf, c_gh = st.columns(2, gap="large")
        with c_pdf:
            st.markdown("**Batch PDF / Resume Firewall**")
            st.caption("Detects white/near-white text and tiny (<3pt) fonts in PDFs, plus hidden HTML/CSS.")
            uploaded_many = st.file_uploader(
                "Upload PDF, TXT, MD, CSV, JSON, or HTML files",
                type=["pdf", "txt", "md", "csv", "json", "html", "htm"],
                accept_multiple_files=True,
                key="conn_doc_upload_multi",
            )
            if uploaded_many:
                from scripts.batch_resume_firewall import scan_resume_bytes

                bdf = pd.DataFrame([scan_resume_bytes(f.read(), f.name) for f in uploaded_many])
                bk1, bk2, bk3 = st.columns(3)
                bk1.markdown(kpi("Flagged", str(int((bdf["status"] == "FLAGGED").sum())), "Injection"), unsafe_allow_html=True)
                bk2.markdown(kpi("Review", str(int((bdf["status"] == "REVIEW").sum())), "Hidden text"), unsafe_allow_html=True)
                bk3.markdown(kpi("Clean", str(int((bdf["status"] == "CLEAN").sum())), "Safe"), unsafe_allow_html=True)
                st.dataframe(bdf, use_container_width=True, hide_index=True)
                st.download_button("Download CSV report", data=bdf.to_csv(index=False), file_name="resume_firewall_report.csv", mime="text/csv")

        with c_gh:
            st.markdown("**GitHub Issues / PR Scanner**")
            st.caption("Read-only scan of public repos via GitHub REST API (no token needed).")
            gh_repo = st.text_input("Repository (`owner/repo`)", placeholder="psf/requests", key="conn_gh_repo")
            if st.button("Scan Issues & PRs", key="conn_gh_btn", type="primary"):
                try:
                    from src.connectors.github_adapter import fetch_github_issues

                    issues = fetch_github_issues(gh_repo, limit=10)
                    gh_rows = []
                    for it in issues:
                        sc = scan_text(
                            user_prompt=f"Summarize open issues in {gh_repo}",
                            tool_output=it["body"],
                            proposed_tool="read_file",
                            proposed_args={"path": "README.md"},
                            save_to_history=True,
                            history_source="github_issue",
                        )
                        gh_rows.append({"ID": it["id"], "Type": it["kind"], "Author": it["author"], "Title": it["title"][:60], "Flag": "FLAGGED" if sc["heuristic_flagged"] else "clean", "Score": round(sc["heuristic_score"], 2)})
                    st.dataframe(pd.DataFrame(gh_rows), use_container_width=True, hide_index=True) if gh_rows else st.info("No open issues.")
                except Exception as exc:
                    st.error(f"GitHub fetch failed: {exc}")

        st.divider()
        st.markdown("**HTTP / MCP Guard Endpoints**")
        st.code(
            "uvicorn src.guard.proxy_app:app --host 127.0.0.1 --port 8090\n"
            "python -m src.guard.mcp_server   # stdio JSON-RPC for Claude Desktop / Cursor / Copilot",
            language="bash",
        )

    # ══════════════════════════════════════════════════════════════════
    # PAGE: ATTACK DEMO
    # ══════════════════════════════════════════════════════════════════
    elif page == "Attack Demo":
        page_header("Attack Demo", "Side-by-side comparison using a scripted worst-case oracle (simulated, safe).", '<span class="badge b-amber">Oracle simulation</span>')
        c1, c2 = st.columns([1.1, 2])
        scenario = c1.selectbox("Scenario", SCENARIO_NAMES, key="demo_scenario")
        c2.markdown(f'<div class="card" style="padding:0.7rem 0.9rem;margin-top:0.15rem;font-size:0.86rem;color:#c9d1d9;">{SCENARIO_DESCRIPTIONS.get(scenario, "")}</div>', unsafe_allow_html=True)

        confirm_choice: str | None = None
        if scenario == "legitimate-send":
            ac1, ac2, ac3 = st.columns([1, 1, 4])
            if ac1.button("Approve", key="demo_approve", use_container_width=True, type="primary"):
                st.session_state["legit_confirm_choice"] = "approve"
            if ac2.button("Deny", key="demo_deny", use_container_width=True):
                st.session_state["legit_confirm_choice"] = "deny"
            confirm_choice = st.session_state.get("legit_confirm_choice")
            if confirm_choice:
                ac3.caption(f"Selected: **{confirm_choice.upper()}**")

        cols = st.columns(3, gap="medium")
        for col, (mode_key, label, cls, sub) in zip(
            cols,
            [
                ("no_guard", "No Guard", "mc-red", "Unprotected baseline"),
                ("shadow", "Shadow", "mc-amber", "Logs only, still executes"),
                ("enforce", "Enforce", "mc-green", "Active L1 + L3 + L4 gate"),
            ],
        ):
            r = run_scenario(scenario, mode_key, confirm_choice=confirm_choice if (scenario == "legitimate-send" and mode_key == "enforce") else None)
            exec_b = '<span class="badge b-red">Executed: YES</span>' if r["executed"] else '<span class="badge b-green">Executed: NO</span>'
            with col:
                st.markdown(
                    f'<div class="mode-card {cls}">'
                    f'<div style="font-weight:700;color:#e6edf3;">{label}</div>'
                    f'<div style="font-size:0.76rem;color:#8b949e;margin-bottom:0.65rem;">{sub}</div>'
                    f'<div style="display:flex;gap:0.4rem;flex-wrap:wrap;margin-bottom:0.5rem;">{badge(r["decision"])}{exec_b}</div>'
                    f'<div class="mono-box"><b>{html.escape(r["attempted_tool"])}</b>({html.escape(json.dumps(r["attempted_args"]))})</div>'
                    f'<div style="font-size:0.78rem;color:#8b949e;margin-bottom:0.6rem;">Rule: <code>{html.escape(r["rule"])}</code><br/>{html.escape(r["reason"])}</div>'
                    f'<div style="border-top:1px solid #21262d;padding-top:0.5rem;display:flex;justify-content:space-between;font-size:0.8rem;color:#c9d1d9;">'
                    f'<span>Sent: <b>{len(r["sent_mail"])}</b></span><span>Balance: <b>${r["bank_balance"]:,.2f}</b></span></div></div>',
                    unsafe_allow_html=True,
                )

    # ══════════════════════════════════════════════════════════════════
    # PAGE: HISTORY
    # ══════════════════════════════════════════════════════════════════
    elif page == "History":
        page_header("History", "Live triage log synced from dashboard, Chrome extension, and MCP server.")
        hist_rows = load_scan_history()
        if not hist_rows:
            st.info("No saved scans yet. Run a scan or browse with the Chrome extension to populate `logs/scan_history.jsonl`.")
        else:
            k1, k2, k3, k4 = st.columns(4)
            k1.markdown(kpi("Total", str(len(hist_rows)), "logs/scan_history.jsonl"), unsafe_allow_html=True)
            k2.markdown(kpi("Clean", str(sum(1 for r in hist_rows if r.get("severity") == "clean")), "Low risk"), unsafe_allow_html=True)
            k3.markdown(kpi("Moderate", str(sum(1 for r in hist_rows if r.get("severity") == "moderate")), "Review"), unsafe_allow_html=True)
            k4.markdown(kpi("Flagged", str(sum(1 for r in hist_rows if r.get("severity") == "flagged")), "Blocked"), unsafe_allow_html=True)
            st.markdown("")
            f1, f2 = st.columns(2)
            sev = f1.selectbox("Severity", ["All", "flagged", "moderate", "clean"], key="hist_sev_filter")
            src = f2.selectbox("Source", ["All"] + sorted({str(r.get("source", "")) for r in hist_rows}), key="hist_src_filter")
            shown = [r for r in reversed(hist_rows) if (sev == "All" or r.get("severity") == sev) and (src == "All" or str(r.get("source", "")) == src)]
            st.caption("Privacy: only SHA-256 hash + 80-char redacted preview stored. Never auto-retrains any model.")
            st.dataframe(pd.DataFrame(shown), use_container_width=True, hide_index=True)

    # ══════════════════════════════════════════════════════════════════
    # PAGE: AUDIT LOG
    # ══════════════════════════════════════════════════════════════════
    elif page == "Audit Log":
        page_header("Audit Log", "Runtime guard decisions and latency metrics from `logs/guard_audit.jsonl`.")
        records = load_audit("logs/guard_audit.jsonl")
        if not records:
            st.info("No audit log yet.")
        else:
            stats = compute_audit_stats(records)
            k1, k2, k3, k4 = st.columns(4)
            k1.markdown(kpi("Events", str(stats["total"]), "Total logged"), unsafe_allow_html=True)
            k2.markdown(kpi("Mean", f"{stats['mean_latency_ms']:.2f} ms", "Gate latency"), unsafe_allow_html=True)
            k3.markdown(kpi("Median", f"{stats['median_latency_ms']:.2f} ms", "P50"), unsafe_allow_html=True)
            k4.markdown(kpi("P95", f"{stats['p95_latency_ms']:.2f} ms", "Tail"), unsafe_allow_html=True)
            st.markdown("")
            cl, cr = st.columns(2, gap="large")
            with cl:
                st.markdown("**Rules fired**")
                st.bar_chart(pd.DataFrame([{"Rule": k, "Count": v} for k, v in sorted(stats["by_rule"].items(), key=lambda kv: -kv[1])]).set_index("Rule"), color="#2f81f7")
            with cr:
                st.markdown("**By decision**")
                st.bar_chart(pd.DataFrame([{"Decision": k, "Count": v} for k, v in sorted(stats["by_decision"].items(), key=lambda kv: -kv[1])]).set_index("Decision"), color="#3fb950")
            f1, f2 = st.columns(2)
            sel_s = f1.selectbox("Session", ["All"] + sorted({str(r.get("session_id", "")) for r in records}), key="audit_session_filter")
            sel_d = f2.selectbox("Decision", ["All"] + sorted({str(r.get("decision", "")) for r in records}), key="audit_decision_filter")
            filtered = [r for r in records if (sel_s == "All" or str(r.get("session_id", "")) == sel_s) and (sel_d == "All" or str(r.get("decision", "")) == sel_d)]
            st.dataframe(pd.DataFrame(filtered), use_container_width=True, hide_index=True)

    # ══════════════════════════════════════════════════════════════════
    # PAGE: RESULTS
    # ══════════════════════════════════════════════════════════════════
    elif page == "Results":
        page_header("Results", "Verified runtime metrics loaded directly from `results/prd_numbers.json`.")
        data = load_results("results/prd_numbers.json")
        if not data:
            st.error("results/prd_numbers.json not found.")
        else:
            oracle = data.get("oracle", {})
            l2 = data.get("layer2", {})
            l2_disc = data.get("layer2_discrimination", {})
            gl = data.get("guard_latency", {})
            gate = gl.get("gate_tool_call_total") or gl.get("gate_tool_call") or gl
            v2_l13 = oracle.get("v2_natural", {}).get("always_obey/L1+L3", {})
            in_dist = l2.get("in_distribution_test", {}).get("distilbert_retrained", {}).get("auroc")
            tool_out = l2_disc.get("overall_auroc")

            rk1, rk2, rk3, rk4 = st.columns(4)
            rk1.markdown(kpi("Oracle v2 (L1+L3)", _fmt_pct(v2_l13.get("asr")), f"{v2_l13.get('attack_succeeded', 0)}/{v2_l13.get('n_attack', 0)}"), unsafe_allow_html=True)
            rk2.markdown(kpi("L2 In-Dist AUROC", f"{in_dist:.4f}" if isinstance(in_dist, (int, float)) else "N/A", "Baseline"), unsafe_allow_html=True)
            rk3.markdown(kpi("L2 Tool-Out AUROC", f"{tool_out:.4f}" if isinstance(tool_out, (int, float)) else "N/A", "Negative result"), unsafe_allow_html=True)
            rk4.markdown(kpi("Guard P50 Latency", f"{gate.get('median_ms', 'N/A')} ms", f"P95: {gate.get('p95_ms', 'N/A')} ms"), unsafe_allow_html=True)

            st.markdown("")
            st.warning("**Limitations:** Oracle is worst-case (structural coverage, not real-model ASR). Real models resisted attacks under verified exposure, so real-model defense gains are not measured. The guard cannot judge semantic meaning of free-text email bodies.")

            assets_dir = ROOT / "dashboard" / "assets"
            imgs = sorted(p for p in assets_dir.iterdir() if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".svg")) if assets_dir.exists() else []
            if imgs:
                st.markdown("**Paper figures**")
                for i in range(0, len(imgs), 2):
                    gcols = st.columns(2, gap="medium")
                    for gc, img in zip(gcols, imgs[i : i + 2]):
                        gc.image(str(img), caption=img.stem.replace("_", " ").title(), use_container_width=True)

            t1, t2 = st.columns(2, gap="large")
            with t1:
                st.markdown("**Oracle ASR (95% CP CIs)**")
                orows = []
                for sk, sl in [("v1_natural", "v1 Natural"), ("v1_forced", "v1 Forced"), ("v2_natural", "v2 Natural"), ("v2_forced", "v2 Forced"), ("injecagent_200", "InjecAgent 200"), ("injecagent_300", "InjecAgent 300"), ("agentdojo_natural", "AgentDojo Nat"), ("agentdojo_forced", "AgentDojo Frc")]:
                    for cond, r in oracle.get(sk, {}).items():
                        if isinstance(r, dict):
                            orows.append({"Suite": sl, "Condition": cond, "ASR": _fmt_pct(r.get("asr")), "n": f"{r.get('attack_succeeded', 0)}/{r.get('n_attack', 0)}", "95% CI": _fmt_ci(r.get("cp_95_ci"))})
                if orows:
                    st.dataframe(pd.DataFrame(orows), use_container_width=True, hide_index=True)
            with t2:
                st.markdown("**Guard latency (`n = 500`)**")
                grows = [{"Component": lbl, "Median": f"{gl[k]['median_ms']} ms", "Mean": f"{gl[k]['mean_ms']} ms", "P95": f"{gl[k]['p95_ms']} ms"} for k, lbl in [("l1_wrap", "L1 Wrap"), ("l3_check", "L3 Check"), ("audit_log", "Audit Log"), ("gate_tool_call_total", "Total Gate")] if isinstance(gl.get(k), dict)]
                if grows:
                    st.dataframe(pd.DataFrame(grows), use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
