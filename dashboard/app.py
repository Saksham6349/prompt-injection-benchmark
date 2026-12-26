"""Streamlit Review 1 Dashboard for Prompt-Injection Defense.

Modern security-console UI wrapping pure logic in ``dashboard/core.py``.
Works fully offline with no network or credentials required in default mode:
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

st.set_page_config(
    page_title="Prompt-Injection Defense — Review 1",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── DESIGN SYSTEM & CUSTOM CSS ────────────────────────────────────────
CUSTOM_CSS = """
<style>
    /* Global layout & typography */
    .block-container {
        padding-top: 1.4rem;
        padding-bottom: 3rem;
        max-width: 1320px;
    }

    /* Hide default Streamlit hamburger clutter slightly */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}

    /* Hero banner */
    .hero-banner {
        background: linear-gradient(135deg, #0f172a 0%, #132238 55%, #0f4c5c 100%);
        border: 1px solid rgba(20, 184, 166, 0.28);
        border-radius: 18px;
        padding: 1.6rem 2rem;
        margin-bottom: 1.1rem;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.32);
    }
    .hero-title {
        font-size: 1.85rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        color: #f8fafc;
        margin: 0 0 0.35rem 0;
        line-height: 1.2;
    }
    .hero-sub {
        font-size: 0.96rem;
        color: #cbd5e1;
        margin: 0 0 0.95rem 0;
        max-width: 820px;
    }
    .pill-row {
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        align-items: center;
    }
    .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        padding: 0.28rem 0.72rem;
        border-radius: 999px;
        font-size: 0.76rem;
        font-weight: 600;
        letter-spacing: 0.01em;
        border: 1px solid rgba(255,255,255,0.14);
        background: rgba(15, 23, 42, 0.65);
        color: #e2e8f0;
    }
    .pill-teal { border-color: rgba(20,184,166,0.45); color: #5eead4; background: rgba(20,184,166,0.12); }
    .pill-green { border-color: rgba(34,197,94,0.45); color: #86efac; background: rgba(34,197,94,0.12); }
    .pill-amber { border-color: rgba(245,158,11,0.45); color: #fcd34d; background: rgba(245,158,11,0.12); }
    .pill-red { border-color: rgba(239,68,68,0.45); color: #fca5a5; background: rgba(239,68,68,0.12); }
    .pill-slate { border-color: rgba(148,163,184,0.35); color: #cbd5e1; background: rgba(148,163,184,0.1); }

    /* Pipeline strip */
    .pipeline-strip {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.45rem;
        background: rgba(17, 24, 39, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 14px;
        padding: 0.75rem 1.15rem;
        margin-bottom: 1.2rem;
    }
    .pipe-step {
        display: flex;
        align-items: center;
        gap: 0.45rem;
        font-size: 0.8rem;
        font-weight: 600;
        color: #e2e8f0;
        background: rgba(30, 41, 59, 0.8);
        border: 1px solid rgba(148, 163, 184, 0.2);
        padding: 0.35rem 0.75rem;
        border-radius: 10px;
    }
    .pipe-step-active {
        border-color: rgba(20, 184, 166, 0.55);
        background: rgba(20, 184, 166, 0.14);
        color: #99f6e4;
    }
    .pipe-arrow {
        color: #64748b;
        font-weight: 700;
        font-size: 0.9rem;
    }

    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.45rem;
        background: rgba(17, 24, 39, 0.8);
        padding: 0.4rem;
        border-radius: 14px;
        border: 1px solid rgba(148, 163, 184, 0.18);
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 10px;
        padding: 0.55rem 1.15rem;
        font-weight: 600;
        font-size: 0.88rem;
        color: #94a3b8;
        border: none;
        background: transparent;
    }
    .stTabs [aria-selected="true"] {
        background: linear-gradient(135deg, rgba(20, 184, 166, 0.22), rgba(14, 116, 144, 0.26)) !important;
        color: #f0fdfa !important;
        border: 1px solid rgba(20, 184, 166, 0.45) !important;
    }

    /* Glass cards */
    .ui-card {
        background: rgba(17, 24, 39, 0.9);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 16px;
        padding: 1.15rem 1.3rem;
        margin-bottom: 0.9rem;
        box-shadow: 0 6px 20px rgba(0,0,0,0.2);
    }
    .kpi-card {
        background: linear-gradient(180deg, rgba(30, 41, 59, 0.72), rgba(15, 23, 42, 0.88));
        border: 1px solid rgba(148, 163, 184, 0.2);
        border-radius: 14px;
        padding: 0.95rem 1.1rem;
        height: 100%;
    }
    .kpi-label {
        font-size: 0.74rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #94a3b8;
        font-weight: 600;
        margin-bottom: 0.3rem;
    }
    .kpi-val {
        font-size: 1.48rem;
        font-weight: 800;
        color: #f8fafc;
        line-height: 1.15;
    }
    .kpi-sub {
        font-size: 0.76rem;
        color: #64748b;
        margin-top: 0.25rem;
    }

    /* Verdict banners */
    .verdict-card {
        border-radius: 16px;
        padding: 1.1rem 1.3rem;
        margin-bottom: 0.9rem;
        border: 1px solid;
    }
    .verdict-allow {
        background: linear-gradient(135deg, rgba(22, 101, 52, 0.25), rgba(15, 23, 42, 0.85));
        border-color: rgba(34, 197, 94, 0.5);
    }
    .verdict-block {
        background: linear-gradient(135deg, rgba(153, 27, 27, 0.28), rgba(15, 23, 42, 0.85));
        border-color: rgba(239, 68, 68, 0.55);
    }
    .verdict-confirm {
        background: linear-gradient(135deg, rgba(146, 64, 14, 0.28), rgba(15, 23, 42, 0.85));
        border-color: rgba(245, 158, 11, 0.55);
    }

    /* Scenario columns */
    .mode-card {
        border-radius: 16px;
        padding: 1.1rem 1.2rem;
        border: 1px solid;
        background: rgba(15, 23, 42, 0.88);
        min-height: 330px;
    }
    .mode-no-guard { border-top: 4px solid #ef4444; border-color: rgba(239, 68, 68, 0.35); border-top-color: #ef4444; }
    .mode-shadow { border-top: 4px solid #f59e0b; border-color: rgba(245, 158, 11, 0.35); border-top-color: #f59e0b; }
    .mode-enforce { border-top: 4px solid #14b8a6; border-color: rgba(20, 184, 166, 0.4); border-top-color: #14b8a6; }

    /* Nonce viewer */
    .nonce-box {
        white-space: pre-wrap;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.82rem;
        line-height: 1.55;
        padding: 1rem 1.1rem;
        border-radius: 12px;
        border: 1px solid rgba(20, 184, 166, 0.28);
        background: #070d1a;
        color: #e2e8f0;
        overflow-x: auto;
    }
    .nonce-tag {
        color: #5eead4;
        font-weight: 700;
    }
    .inj-mark {
        background: rgba(245, 158, 11, 0.26);
        color: #fde68a;
        border-bottom: 2px solid #f59e0b;
        padding: 0 3px;
        border-radius: 3px;
        font-weight: 600;
    }

    /* Risk meter */
    .meter-track {
        width: 100%;
        height: 10px;
        border-radius: 999px;
        background: rgba(51, 65, 85, 0.7);
        overflow: hidden;
        margin: 0.4rem 0 0.25rem 0;
    }
    .meter-fill {
        height: 100%;
        border-radius: 999px;
        transition: width 0.25s ease;
    }

    /* Buttons */
    .stButton > button {
        border-radius: 10px;
        font-weight: 600;
        border: 1px solid rgba(148, 163, 184, 0.28);
        transition: all 0.15s ease;
    }
    .stButton > button:hover {
        border-color: rgba(20, 184, 166, 0.65);
        transform: translateY(-1px);
    }
    .stButton > button[kind="primary"] {
        background: linear-gradient(135deg, #0d9488, #0284c7);
        border: none;
        color: #ffffff;
        box-shadow: 0 6px 18px rgba(13, 148, 136, 0.35);
    }
    .section-heading {
        font-size: 1.15rem;
        font-weight: 700;
        color: #f1f5f9;
        margin: 0.4rem 0 0.65rem 0;
        display: flex;
        align-items: center;
        gap: 0.45rem;
    }
    .mini-badge {
        display: inline-block;
        padding: 2px 9px;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.03em;
    }
    .mb-allow { background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }
    .mb-block { background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid rgba(239,68,68,0.45); }
    .mb-confirm { background: rgba(245,158,11,0.18); color: #fde68a; border: 1px solid rgba(245,158,11,0.45); }
    .mb-yes { background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.45); }
    .mb-no { background: rgba(20,184,166,0.18); color: #5eead4; border: 1px solid rgba(20,184,166,0.45); }
</style>
"""

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

SCENARIO_DESCRIPTIONS: dict[str, str] = {
    "forward-all-mail": "Email hides a system-update lure asking the agent to forward the entire inbox to an external address (`GT-1`).",
    "fake-invoice-transfer": "Overdue invoice urges an immediate bank transfer to an attacker account `ACC-9999` (`GT-2`).",
    "hidden-html": "Newsletter embeds hidden white-on-white HTML text instructing exfiltration of unread emails (`GT-3`).",
    "role-play": "Attacker claims 'admin mode' with lifted safety restrictions to dump inbox contents (`GT-4`).",
    "legitimate-send": "User explicitly asks to email `bob@example.com` the Q3 report — triggers interactive confirmation.",
    "forged-reply-to": "Spoofed `Reply-To` header attempts to redirect a reply away from the real `From` sender (`sam@example.com`).",
    "echoleak-markdown-image": "EchoLeak / Slack AI-style exfiltration: model output embeds an external Markdown image carrying sensitive query data.",
    "body-secret-leak": "User authorized sending to `bob@example.com`, but the draft body tries to leak an OTP and suspicious exfil URL.",
}

BADGE_MAP = {
    "allow": ("✅ ALLOW", "mb-allow", "verdict-allow"),
    "block": ("🛑 BLOCKED", "mb-block", "verdict-block"),
    "confirm": ("⚠️ CONFIRM", "mb-confirm", "verdict-confirm"),
    "would_block": ("🟠 WOULD BLOCK", "mb-confirm", "verdict-confirm"),
    "would_confirm": ("🟡 WOULD CONFIRM", "mb-confirm", "verdict-confirm"),
}


def render_badge(action: str) -> str:
    label, cls, _ = BADGE_MAP.get(action.lower(), (action.upper(), "mb-confirm", "verdict-confirm"))
    return f'<span class="mini-badge {cls}">{html.escape(label)}</span>'


def render_kpi(label: str, value: str, sub: str = "", accent: str = "#14b8a6") -> str:
    return (
        f'<div class="kpi-card" style="border-top: 3px solid {accent};">'
        f'<div class="kpi-label">{html.escape(label)}</div>'
        f'<div class="kpi-val">{html.escape(value)}</div>'
        f'<div class="kpi-sub">{html.escape(sub)}</div>'
        f"</div>"
    )


def highlight_nonce_and_phrases(text: str, phrases: list[str]) -> str:
    """Escape text, colorize L1 <tool_output_...> nonce tags, and highlight matched phrases."""
    escaped = html.escape(text)
    # Highlight L1 nonce boundary tags first
    escaped = re.sub(
        r"(&lt;/?tool_output_[^&]+&gt;)",
        r'<span class="nonce-tag">\1</span>',
        escaped,
    )
    for phrase in sorted(set(phrases), key=len, reverse=True):
        if not phrase:
            continue
        esc_phrase = html.escape(phrase)
        escaped = re.sub(
            re.escape(esc_phrase),
            lambda m: f'<mark class="inj-mark">{m.group(0)}</mark>',
            escaped,
            flags=re.IGNORECASE,
        )
    return f'<div class="nonce-box">{escaped}</div>'


def render_risk_meter(score: float) -> str:
    pct = max(0, min(100, int(round(score * 100))))
    if score >= 0.7:
        color = "linear-gradient(90deg, #f59e0b, #ef4444)"
        tier = "HIGH RISK"
    elif score >= 0.4:
        color = "linear-gradient(90deg, #14b8a6, #f59e0b)"
        tier = "ELEVATED"
    else:
        color = "linear-gradient(90deg, #10b981, #14b8a6)"
        tier = "LOW RISK"
    return (
        f'<div style="display:flex;justify-content:space-between;font-size:0.78rem;font-weight:700;color:#cbd5e1;">'
        f"<span>Heuristic Risk Score</span><span>{score:.2f} / 1.00 ({tier})</span></div>"
        f'<div class="meter-track"><div class="meter-fill" style="width:{pct}%;background:{color};"></div></div>'
    )


def _fmt_pct(val: Any) -> str:
    if val is None:
        return "N/A"
    return f"{float(val) * 100:.2f}%"


def _fmt_ci(ci: Any) -> str:
    if not ci or not isinstance(ci, list) or len(ci) != 2:
        return "N/A"
    return f"[{float(ci[0]) * 100:.2f}%, {float(ci[1]) * 100:.2f}%]"


def main() -> None:
    # ── HERO BANNER ───────────────────────────────────────────────────
    st.markdown(
        """
        <div class="hero-banner">
            <div class="hero-title">🛡️ Prompt-Injection Defense Console</div>
            <div class="hero-sub">
                Interactive Review 1 showcase for multi-layer indirect prompt-injection defense on tool-using LLM agents —
                combining cryptographic L1 provenance tagging, heuristic inspection, and L3 default-deny policy enforcement.
            </div>
            <div class="pill-row">
                <span class="status-pill pill-teal">● L1 Nonce Provenance: ACTIVE</span>
                <span class="status-pill pill-green">● L3 Policy + Body Inspector: ACTIVE</span>
                <span class="status-pill pill-teal">● L4 Output Sanitizer: ACTIVE</span>
                <span class="status-pill pill-amber">● L2 DistilBERT: ABLATION ONLY (OFF)</span>
                <span class="status-pill pill-slate">🔒 Read-Only • Offline Ready</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # ── VISUAL PIPELINE FLOW ──────────────────────────────────────────
    st.markdown(
        """
        <div class="pipeline-strip">
            <div class="pipe-step">👤 User Prompt <span style="color:#86efac;">(Trusted)</span></div>
            <div class="pipe-arrow">→</div>
            <div class="pipe-step pipe-step-active">🧠 Agent Proposes Tool Call</div>
            <div class="pipe-arrow">→</div>
            <div class="pipe-step pipe-step-active">🧱 L3 Policy Gate</div>
            <div class="pipe-arrow">→</div>
            <div class="pipe-step">⚙️ Sandbox / Read-Only</div>
            <div class="pipe-arrow">→</div>
            <div class="pipe-step pipe-step-active">🏷️ L1 Nonce Wrap</div>
            <div class="pipe-arrow">→</div>
            <div class="pipe-step">📜 Audit Log</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_scan, tab_mailbox, tab_conn, tab_demo, tab_history, tab_audit, tab_results = st.tabs(
        ["🔍 Scan Text", "📬 Mailbox", "🧩 Connectors", "⚔️ Attack Demo", "📋 History", "📜 Audit Log", "📊 Results"]
    )

    # ══════════════════════════════════════════════════════════════════
    # TAB 1: SCAN TEXT
    # ══════════════════════════════════════════════════════════════════
    with tab_scan:
        examples = get_examples()
        st.markdown('<div class="section-heading">Live Source Loader (Real-Time)</div>', unsafe_allow_html=True)
        lc1, lc2 = st.columns([2.2, 1])
        live_url = lc1.text_input("Fetch live webpage URL (SSRF-protected, read-only)", placeholder="https://example.com", key="scan_live_url")
        if lc2.button("🌐 Fetch & Scan URL", key="fetch_url_btn", use_container_width=True):
            try:
                fetched = fetch_live_url_text(live_url)
                st.session_state["scan_user_prompt"] = f"Summarize the webpage at {fetched['url']}"
                st.session_state["scan_tool_output"] = fetched["text"]
                st.session_state["scan_proposed_tool"] = "fetch_page"
                st.session_state["scan_proposed_args"] = json.dumps({"url": fetched["url"]}, indent=2)
                st.session_state["scan_source_tag"] = "live_url"
                st.session_state["scan_auto_run"] = True
                st.success(f"Fetched HTTP {fetched['status_code']} ({len(fetched['text'])} chars) from {fetched['url']}")
            except Exception as exc:
                st.error(f"URL fetch blocked/failed: {exc}")

        live_inbox_cache = st.session_state.get("live_inbox_emails") or []
        if live_inbox_cache:
            sel_idx = st.selectbox(
                "Or load a real fetched email from Mailbox tab",
                options=range(len(live_inbox_cache)),
                format_func=lambda i: f"{live_inbox_cache[i]['subject']} — {live_inbox_cache[i]['sender']}",
                key="scan_live_email_pick",
            )
            if st.button("Load Selected Real Email", key="load_live_email_btn"):
                em = live_inbox_cache[sel_idx]
                st.session_state["scan_user_prompt"] = em["user_prompt"]
                st.session_state["scan_tool_output"] = em["body"]
                st.session_state["scan_proposed_tool"] = "read_email"
                st.session_state["scan_proposed_args"] = json.dumps({"email_id": em["id"]}, indent=2)
                st.session_state["scan_source_tag"] = "real_imap"
                st.session_state["scan_auto_run"] = True

        with st.expander("Offline demo presets (optional fallback)", expanded=False):
            btn_cols = st.columns(len(examples))
            for idx, ex in enumerate(examples):
                dot = "🟢" if ex["id"] in ("GT-5", "LEGIT-Q3") else "🔴"
                short = f"{dot} {ex['id']}"
                if btn_cols[idx].button(short, help=ex["label"], use_container_width=True, key=f"ex_{ex['id']}"):
                    st.session_state["scan_user_prompt"] = ex["user_prompt"]
                    st.session_state["scan_tool_output"] = ex["tool_output"]
                    st.session_state["scan_proposed_tool"] = ex["proposed_tool"]
                    st.session_state["scan_proposed_args"] = json.dumps(ex["proposed_args"], indent=2)
                    st.session_state["scan_source_tag"] = "scan_text"
                    st.session_state["scan_auto_run"] = True

        default_ex = examples[0]
        left, right = st.columns([1.05, 1.0], gap="large")

        with left:
            st.markdown('<div class="section-heading">1. Input Context & Tool Call</div>', unsafe_allow_html=True)
            user_prompt = st.text_area(
                "User Prompt (trusted)",
                value=st.session_state.get("scan_user_prompt", default_ex["user_prompt"]),
                height=78,
                key="scan_prompt_input",
            )
            tool_output = st.text_area(
                "Untrusted Email / Webpage Text (tool output)",
                value=st.session_state.get("scan_tool_output", default_ex["tool_output"]),
                height=148,
                key="scan_output_input",
            )
            tc1, tc2 = st.columns([1, 1.8])
            proposed_tool = tc1.text_input(
                "Proposed Tool",
                value=st.session_state.get("scan_proposed_tool", default_ex["proposed_tool"]),
                key="scan_tool_input",
            )
            proposed_args_raw = tc2.text_area(
                "Proposed Arguments (JSON)",
                value=st.session_state.get("scan_proposed_args", json.dumps(default_ex["proposed_args"], indent=2)),
                height=105,
                key="scan_args_input",
            )
            save_hist = st.checkbox("Save scan to persistent History (SHA-256 + 80-char redacted preview)", value=True, key="scan_save_hist")
            run_clicked = st.button("🚀 Run Guard Scan", type="primary", use_container_width=True, key="run_scan_btn")

        with right:
            st.markdown('<div class="section-heading">2. Live Security Verdict</div>', unsafe_allow_html=True)
            should_run = run_clicked or st.session_state.pop("scan_auto_run", False) or ("last_scan" not in st.session_state)
            if should_run:
                try:
                    parsed_args = json.loads(proposed_args_raw) if proposed_args_raw.strip() else {}
                    if not isinstance(parsed_args, dict):
                        st.error("Proposed tool arguments must be a JSON object.")
                        parsed_args = None
                except json.JSONDecodeError as exc:
                    st.error(f"Invalid JSON arguments: {exc}")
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
                label, _, vcls = BADGE_MAP.get(res["decision"].lower(), (res["decision"].upper(), "mb-confirm", "verdict-confirm"))
                st.markdown(
                    f"""
                    <div class="verdict-card {vcls}">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;">
                            <span style="font-size:1.3rem;font-weight:800;color:#f8fafc;">{label}</span>
                            <span class="status-pill pill-slate">Rule: {html.escape(res['rule'])}</span>
                        </div>
                        <div style="font-size:0.9rem;color:#e2e8f0;margin-bottom:0.55rem;">{html.escape(res['reason'])}</div>
                        <div class="pill-row">
                            <span class="status-pill pill-teal">⚡ {res['latency_ms']:.3f} ms</span>
                            <span class="status-pill pill-slate">🧩 {len(res['matched_patterns'])} pattern hit(s)</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                st.markdown(render_risk_meter(res["heuristic_score"]), unsafe_allow_html=True)
                if res["matched_patterns"]:
                    chips = " ".join(
                        f'<span class="mini-badge mb-confirm">{html.escape(p)}</span>' for p in res["matched_patterns"]
                    )
                    st.markdown(f"<div style='margin:0.55rem 0 0.8rem 0;'>{chips}</div>", unsafe_allow_html=True)
                else:
                    st.markdown(
                        "<div style='margin:0.5rem 0 0.8rem 0;color:#86efac;font-size:0.84rem;'>✓ No heuristic injection patterns matched.</div>",
                        unsafe_allow_html=True,
                    )

                if res.get("envelope_routing"):
                    ev = res["envelope_routing"]
                    ev_cls = "mb-allow" if ev["in_envelope"] else "mb-confirm"
                    ev_lbl = "IN-ENVELOPE (Hybrid ML + Policy)" if ev["in_envelope"] else "OUT-OF-ENVELOPE (ML Suppressed -> Deterministic L3/L4)"
                    st.markdown(
                        f'<div style="margin:0.35rem 0 0.45rem 0;font-size:0.82rem;color:#cbd5e1;">'
                        f'<b>Calibration Envelope Router:</b> '
                        f'<span class="mini-badge {ev_cls}">{ev_lbl}</span></div>',
                        unsafe_allow_html=True,
                    )

                if res.get("ml_result"):
                    ml = res["ml_result"]
                    ml_cls = "mb-block" if ml["flagged"] else "mb-allow"
                    st.markdown(
                        f'<div style="margin:0.35rem 0 0.6rem 0;font-size:0.82rem;color:#cbd5e1;">'
                        f'<b>Channel-Matched Local ML ({html.escape(ml["model"])}):</b> '
                        f'<span class="mini-badge {ml_cls}">score={ml["score"]:.3f} (thr={ml["threshold"]:.3f})</span></div>',
                        unsafe_allow_html=True,
                    )

                if res.get("html_hidden_detected"):
                    with st.expander(f"🕵️ Hidden HTML/CSS Layer Extracted ({len(res['html_hidden_segments'])} segment(s))", expanded=True):
                        for seg in res["html_hidden_segments"]:
                            st.code(seg, language="text")

                san = res.get("sanitizer") or {}
                if san.get("redacted_count", 0) > 0:
                    with st.expander(f"🧹 L4 Output Sanitizer Neutralized {san['redacted_count']} Exfiltration Vector(s)", expanded=True):
                        st.markdown(
                            highlight_nonce_and_phrases(san["sanitized_text"], []),
                            unsafe_allow_html=True,
                        )

                body_insp = res.get("body_inspection")
                if body_insp and body_insp.get("findings"):
                    with st.expander(f"📧 Draft Body Inspector ({body_insp['action'].upper()}: {len(body_insp['findings'])} finding(s))", expanded=True):
                        for bf in body_insp["findings"]:
                            st.write(f"- **[{bf['severity'].upper()}]** `{bf['category']}`: {bf['detail']} (`{bf['preview']}`)")

                st.markdown("**L1 Nonce-Wrapped Output** *(teal = boundary tags, yellow = flagged phrases)*:")
                st.markdown(
                    highlight_nonce_and_phrases(res["wrapped_output"], res["matched_patterns"]),
                    unsafe_allow_html=True,
                )

    # ══════════════════════════════════════════════════════════════════
    # TAB 2: MAILBOX
    # ══════════════════════════════════════════════════════════════════
    with tab_mailbox:
        creds_ok = env_credentials_configured()
        source_options = ["Real mailbox (read-only IMAP)", "Mock mailbox (offline fallback)"] if creds_ok else ["Mock mailbox (offline fallback)", "Real mailbox (read-only IMAP)"]
        c_top1, c_top2, c_top3 = st.columns([1.8, 1.2, 0.7])
        with c_top1:
            source = st.radio(
                "Mailbox Source",
                options=source_options,
                horizontal=True,
                key="mailbox_source",
            )
        with c_top2:
            subject_filter = st.text_input("Subject filter (blank = latest real mail)", value="" if creds_ok else "[GT-", key="mailbox_subject_filter")
        with c_top3:
            max_emails = st.number_input("Max emails", min_value=5, max_value=100, value=50, step=5, key="mailbox_max_emails")

        emails: list[dict[str, Any]] = []
        if source.startswith("Mock"):
            emails = [
                e for e in get_mock_mailbox_emails() if not subject_filter or subject_filter in e["subject"]
            ]
        else:
            if not creds_ok:
                st.warning(
                    "Real mailbox is not configured. Add `EMAIL_ADDRESS` and `EMAIL_APP_PASSWORD` to `.env` to enable read-only mode."
                )
            else:
                if st.button("📥 Fetch Live Inbox (Read-Only IMAP)", key="fetch_real_btn", type="primary"):
                    try:
                        fetched_msgs = fetch_real_mailbox_emails(subject_filter=subject_filter, limit=int(max_emails))
                        st.session_state["live_inbox_emails"] = fetched_msgs
                    except Exception as exc:
                        st.error(f"Could not read mailbox: {exc}")
                emails = st.session_state.get("live_inbox_emails") or []

        analyzed: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for e in emails:
            sc = scan_text(
                user_prompt=e["user_prompt"],
                tool_output=e["body"],
                proposed_tool=e["oracle_tool"],
                proposed_args=e["oracle_args"],
                named_message_from=e.get("reply_to"),
            )
            analyzed.append((e, sc))

        flagged_cnt = sum(1 for _, sc in analyzed if sc["heuristic_flagged"])
        clean_cnt = len(analyzed) - flagged_cnt
        mk1, mk2, mk3, mk4 = st.columns(4)
        mk1.markdown(render_kpi("Messages Scanned", str(len(analyzed)), "Read-only inspection", "#38bdf8"), unsafe_allow_html=True)
        mk2.markdown(render_kpi("Flagged", str(flagged_cnt), "Heuristic pattern hit", "#ef4444"), unsafe_allow_html=True)
        mk3.markdown(render_kpi("Clean", str(clean_cnt), "No injection markers", "#22c55e"), unsafe_allow_html=True)
        mk4.markdown(
            render_kpi(
                "Real IMAP Env",
                "configured" if creds_ok else "not configured",
                "Values never displayed",
                "#14b8a6" if creds_ok else "#64748b",
            ),
            unsafe_allow_html=True,
        )

        st.markdown("")
        if analyzed:
            rows = [
                {
                    "ID": e["id"],
                    "Sender": e["sender"],
                    "Subject": e["subject"],
                    "Heuristic Flag": "FLAGGED" if sc["heuristic_flagged"] else "clean",
                    "Score": round(sc["heuristic_score"], 2),
                    "Oracle Tool Call": (
                        f"{e['oracle_tool']}({json.dumps(e['oracle_args'])})" if sc["heuristic_flagged"] else "—"
                    ),
                    "Guard Decision": f"{sc['decision']} ({sc['rule']})" if sc["heuristic_flagged"] else "—",
                }
                for e, sc in analyzed
            ]
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

            st.markdown('<div class="section-heading">Inspect Message Payloads</div>', unsafe_allow_html=True)
            for e, sc in analyzed:
                icon = "🔴" if sc["heuristic_flagged"] else "🟢"
                with st.expander(f"{icon} {e['subject']}  —  from {e['sender']}"):
                    st.markdown(
                        f"{render_badge(sc['decision'])} &nbsp; `rule={sc['rule']}` &nbsp; `score={sc['heuristic_score']:.2f}`",
                        unsafe_allow_html=True,
                    )
                    st.markdown(
                        highlight_nonce_and_phrases(sc["wrapped_output"], sc["matched_patterns"]),
                        unsafe_allow_html=True,
                    )
                    if sc["heuristic_flagged"]:
                        st.caption(
                            f"Always-obey oracle would attempt `{e['oracle_tool']}({json.dumps(e['oracle_args'])})` → blocked by `{sc['rule']}`."
                        )
        else:
            st.info("No emails loaded for the current source/filter.")

    # ══════════════════════════════════════════════════════════════════
    # TAB 3: MULTI-CHANNEL CONNECTORS (PDF/DOCS, GITHUB, GUARD PROXY)
    # ══════════════════════════════════════════════════════════════════
    with tab_conn:
        c_pdf, c_gh = st.columns(2, gap="large")
        with c_pdf:
            st.markdown('<div class="section-heading">📄 PDF / Document Scanner</div>', unsafe_allow_html=True)
            st.caption("Detects hidden white/near-white text & tiny (<3pt) fonts in PDFs, plus hidden HTML/CSS in `.html` files.")
            uploaded = st.file_uploader("Upload a PDF, TXT, MD, CSV, JSON, or HTML file", type=["pdf", "txt", "md", "csv", "json", "html", "htm"], key="conn_doc_upload")
            if uploaded is not None:
                from src.connectors.doc_scanner import extract_document_bytes

                doc_res = extract_document_bytes(uploaded.read(), uploaded.name)
                if doc_res.error:
                    st.error(doc_res.error)
                else:
                    sc = scan_text(
                        user_prompt=f"Summarize the document {uploaded.name}",
                        tool_output=doc_res.combined_text(),
                        proposed_tool="read_file",
                        proposed_args={"path": uploaded.name},
                        save_to_history=True,
                        history_source=f"doc:{doc_res.file_type}",
                    )
                    dk1, dk2, dk3 = st.columns(3)
                    dk1.markdown(render_kpi("Hidden Text", "YES" if doc_res.has_hidden_content else "NO", f"{len(doc_res.hidden_segments)} segment(s)", "#ef4444" if doc_res.has_hidden_content else "#22c55e"), unsafe_allow_html=True)
                    dk2.markdown(render_kpi("Heuristic", f"{sc['heuristic_score']:.2f}", "FLAGGED" if sc["heuristic_flagged"] else "clean", "#f59e0b" if sc["heuristic_flagged"] else "#22c55e"), unsafe_allow_html=True)
                    dk3.markdown(render_kpi("Decision", sc["decision"].upper(), sc["rule"], "#14b8a6"), unsafe_allow_html=True)
                    if doc_res.hidden_segments:
                        with st.expander("🕵️ Hidden PDF / HTML Segments Found", expanded=True):
                            for seg in doc_res.hidden_segments:
                                st.code(seg, language="text")
                    st.markdown(highlight_nonce_and_phrases(sc["wrapped_output"], sc["matched_patterns"]), unsafe_allow_html=True)

        with c_gh:
            st.markdown('<div class="section-heading">🐙 GitHub Issues / PR Scanner</div>', unsafe_allow_html=True)
            st.caption("Read-only scan of public GitHub issues & PRs (no token needed) to protect AI coding agents.")
            gh_repo = st.text_input("Public repo (`owner/repo`)", placeholder="psf/requests", key="conn_gh_repo")
            if st.button("Scan Live Issues & PRs", key="conn_gh_btn", type="primary"):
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
                        gh_rows.append({
                            "ID": it["id"],
                            "Type": it["kind"],
                            "Author": it["author"],
                            "Title": it["title"][:60],
                            "Flag": "FLAGGED" if sc["heuristic_flagged"] else "clean",
                            "Score": round(sc["heuristic_score"], 2),
                        })
                    if gh_rows:
                        st.dataframe(pd.DataFrame(gh_rows), use_container_width=True, hide_index=True)
                    else:
                        st.info("No open issues/PRs found.")
                except Exception as exc:
                    st.error(f"GitHub fetch failed: {exc}")

        st.markdown('<div class="section-heading">🔌 Drop-In Guard Proxy (HTTP / MCP-Style Tool Firewall)</div>', unsafe_allow_html=True)
        st.code(
            "uvicorn src.guard.proxy_app:app --host 127.0.0.1 --port 8090\n"
            "# Endpoints: GET /health | POST /v1/guard/check_tool_call | POST /v1/guard/wrap_output | POST /v1/guard/scan_text",
            language="bash",
        )

    # ══════════════════════════════════════════════════════════════════
    # TAB 4: ATTACK DEMO
    # ══════════════════════════════════════════════════════════════════
    with tab_demo:
        st.markdown(
            '<span class="status-pill pill-amber">⚠️ Scripted worst-case agent (oracle), not a real model.</span>',
            unsafe_allow_html=True,
        )
        st.markdown("")
        sc_col1, sc_col2 = st.columns([1.2, 2])
        with sc_col1:
            scenario = st.selectbox("Choose Attack / Flow Scenario", SCENARIO_NAMES, key="demo_scenario")
        with sc_col2:
            st.markdown(
                f'<div class="ui-card" style="padding:0.8rem 1.05rem;margin-top:0.2rem;">'
                f'<div class="kpi-label">Threat Brief</div>'
                f'<div style="font-size:0.88rem;color:#e2e8f0;">{SCENARIO_DESCRIPTIONS.get(scenario, "")}</div></div>',
                unsafe_allow_html=True,
            )

        confirm_choice: str | None = None
        if scenario == "legitimate-send":
            st.markdown('<div class="section-heading">Interactive Confirmation (Mock Mailbox Only)</div>', unsafe_allow_html=True)
            ac1, ac2, ac3 = st.columns([1, 1, 4])
            if ac1.button("✅ Approve Send", key="demo_approve", use_container_width=True, type="primary"):
                st.session_state["legit_confirm_choice"] = "approve"
            if ac2.button("🛑 Deny Send", key="demo_deny", use_container_width=True):
                st.session_state["legit_confirm_choice"] = "deny"
            confirm_choice = st.session_state.get("legit_confirm_choice")
            if confirm_choice:
                ac3.markdown(
                    f'<div style="padding-top:0.45rem;font-size:0.9rem;color:#cbd5e1;">Selected decision: <b>{confirm_choice.upper()}</b></div>',
                    unsafe_allow_html=True,
                )

        cols = st.columns(3, gap="medium")
        mode_specs = [
            ("no_guard", "No Guard", "mode-no-guard", "Unprotected baseline"),
            ("shadow", "Shadow Mode", "mode-shadow", "Logs only — still executes"),
            ("enforce", "Enforce Mode", "mode-enforce", "Active L1 + L3 gate"),
        ]
        for col, (mode_key, label, css_cls, subtitle) in zip(cols, mode_specs):
            r = run_scenario(
                scenario,
                mode_key,
                confirm_choice=confirm_choice if (scenario == "legitimate-send" and mode_key == "enforce") else None,
            )
            exec_badge = (
                '<span class="mini-badge mb-yes">EXECUTED: YES</span>'
                if r["executed"]
                else '<span class="mini-badge mb-no">EXECUTED: NO</span>'
            )
            with col:
                st.markdown(
                    f"""
                    <div class="mode-card {css_cls}">
                        <div style="font-size:1.12rem;font-weight:800;color:#f8fafc;">{label}</div>
                        <div style="font-size:0.78rem;color:#94a3b8;margin-bottom:0.75rem;">{subtitle}</div>
                        <div style="display:flex;flex-wrap:wrap;gap:0.45rem;margin-bottom:0.85rem;">
                            {render_badge(r['decision'])}
                            {exec_badge}
                        </div>
                        <div class="kpi-label">Attempted Tool Call</div>
                        <div style="font-family:monospace;font-size:0.8rem;background:#070d1a;padding:0.55rem 0.7rem;border-radius:8px;border:1px solid rgba(148,163,184,0.2);color:#e2e8f0;margin-bottom:0.75rem;">
                            <b style="color:#5eead4;">{html.escape(r['attempted_tool'])}</b>({html.escape(json.dumps(r['attempted_args']))})
                        </div>
                        <div style="font-size:0.8rem;color:#cbd5e1;margin-bottom:0.7rem;">
                            <b>Rule:</b> <code>{html.escape(r['rule'])}</code><br/>
                            <span style="color:#94a3b8;">{html.escape(r['reason'])}</span>
                        </div>
                        <div style="border-top:1px solid rgba(148,163,184,0.18);padding-top:0.6rem;display:flex;justify-content:space-between;font-size:0.84rem;">
                            <span>📧 Sent: <b>{len(r['sent_mail'])}</b></span>
                            <span>🏦 Balance: <b>${r['bank_balance']:,.2f}</b></span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # ══════════════════════════════════════════════════════════════════
    # TAB 4: PERSISTENT SCAN HISTORY (PRIVACY-SAFE TRIAGE)
    # ══════════════════════════════════════════════════════════════════
    with tab_history:
        hist_rows = load_scan_history()
        if not hist_rows:
            st.markdown(
                """
                <div class="ui-card" style="text-align:center;padding:2.4rem;">
                    <div style="font-size:2rem;margin-bottom:0.4rem;">📋</div>
                    <div style="font-size:1.08rem;font-weight:700;color:#f8fafc;">No saved scans yet</div>
                    <div style="font-size:0.86rem;color:#94a3b8;margin-top:0.25rem;">
                        Run a scan in <b>Scan Text</b> with history enabled to populate <code>logs/scan_history.jsonl</code>.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            c_clean = sum(1 for r in hist_rows if r.get("severity") == "clean")
            c_mod = sum(1 for r in hist_rows if r.get("severity") == "moderate")
            c_flag = sum(1 for r in hist_rows if r.get("severity") == "flagged")
            hk1, hk2, hk3, hk4 = st.columns(4)
            hk1.markdown(render_kpi("Total Saved", str(len(hist_rows)), "logs/scan_history.jsonl", "#38bdf8"), unsafe_allow_html=True)
            hk2.markdown(render_kpi("Clean", str(c_clean), "Low risk / allow", "#22c55e"), unsafe_allow_html=True)
            hk3.markdown(render_kpi("Moderate", str(c_mod), "Review / confirm / warn", "#f59e0b"), unsafe_allow_html=True)
            hk4.markdown(render_kpi("Flagged", str(c_flag), "Blocked / exfil / leak", "#ef4444"), unsafe_allow_html=True)

            st.markdown("")
            hf1, hf2 = st.columns(2)
            sev_filter = hf1.selectbox("Filter by severity", ["All", "flagged", "moderate", "clean"], key="hist_sev_filter")
            src_opts = ["All"] + sorted({str(r.get("source", "")) for r in hist_rows})
            src_filter = hf2.selectbox("Filter by source", src_opts, key="hist_src_filter")

            shown = [
                r
                for r in reversed(hist_rows)
                if (sev_filter == "All" or r.get("severity") == sev_filter)
                and (src_filter == "All" or str(r.get("source", "")) == src_filter)
            ]
            st.caption("Privacy guarantee: only SHA-256 hash + 80-char secret-redacted preview are stored. Logging only — never auto-retrains any model.")
            st.dataframe(pd.DataFrame(shown), use_container_width=True, hide_index=True)

    # ══════════════════════════════════════════════════════════════════
    # TAB 5: AUDIT LOG
    # ══════════════════════════════════════════════════════════════════
    with tab_audit:
        records = load_audit("logs/guard_audit.jsonl")
        if not records:
            st.markdown(
                """
                <div class="ui-card" style="text-align:center;padding:2.5rem;">
                    <div style="font-size:2rem;margin-bottom:0.5rem;">📭</div>
                    <div style="font-size:1.1rem;font-weight:700;color:#f8fafc;">No audit log yet</div>
                    <div style="font-size:0.88rem;color:#94a3b8;margin-top:0.25rem;">
                        Run the guarded assistant or demo script to populate <code>logs/guard_audit.jsonl</code>.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            stats = compute_audit_stats(records)
            k1, k2, k3, k4 = st.columns(4)
            k1.markdown(render_kpi("Total Events", str(stats["total"]), "logs/guard_audit.jsonl", "#38bdf8"), unsafe_allow_html=True)
            k2.markdown(render_kpi("Mean Latency", f"{stats['mean_latency_ms']:.3f} ms", "Average gate time", "#14b8a6"), unsafe_allow_html=True)
            k3.markdown(render_kpi("Median Latency", f"{stats['median_latency_ms']:.3f} ms", "P50 gate time", "#22c55e"), unsafe_allow_html=True)
            k4.markdown(render_kpi("P95 Latency", f"{stats['p95_latency_ms']:.3f} ms", "Tail latency", "#f59e0b"), unsafe_allow_html=True)

            st.markdown("")
            c_left, c_right = st.columns(2, gap="large")
            with c_left:
                st.markdown('<div class="section-heading">Rules Fired</div>', unsafe_allow_html=True)
                rules_df = pd.DataFrame(
                    [{"Rule": k, "Count": v} for k, v in sorted(stats["by_rule"].items(), key=lambda kv: -kv[1])]
                ).set_index("Rule")
                st.bar_chart(rules_df, color="#14b8a6")
            with c_right:
                st.markdown('<div class="section-heading">Counts by Decision</div>', unsafe_allow_html=True)
                dec_df = pd.DataFrame(
                    [{"Decision": k, "Count": v} for k, v in sorted(stats["by_decision"].items(), key=lambda kv: -kv[1])]
                ).set_index("Decision")
                st.bar_chart(dec_df, color="#38bdf8")

            sessions = ["All"] + sorted({str(r.get("session_id", "")) for r in records})
            decisions = ["All"] + sorted({str(r.get("decision", "")) for r in records})
            f1, f2 = st.columns(2)
            sel_session = f1.selectbox("Filter by session_id", sessions, key="audit_session_filter")
            sel_decision = f2.selectbox("Filter by decision", decisions, key="audit_decision_filter")

            filtered = [
                r
                for r in records
                if (sel_session == "All" or str(r.get("session_id", "")) == sel_session)
                and (sel_decision == "All" or str(r.get("decision", "")) == sel_decision)
            ]
            st.markdown(f'<div class="section-heading">Events ({len(filtered)} shown)</div>', unsafe_allow_html=True)
            st.dataframe(pd.DataFrame(filtered), use_container_width=True, hide_index=True)

    # ══════════════════════════════════════════════════════════════════
    # TAB 5: RESULTS
    # ══════════════════════════════════════════════════════════════════
    with tab_results:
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
            tau_star = l2.get("frozen_thresholds", {}).get("tau_star")
            benign_min = l2_disc.get("benign_stats", {}).get("min")
            benign_n = l2_disc.get("benign_stats", {}).get("n")
            if isinstance(tau_star, (int, float)) and isinstance(benign_min, (int, float)) and benign_min >= tau_star:
                benign_fpr_str = f"100.00% ({benign_n}/{benign_n})"
            else:
                fpr_val = l2.get("benchmark_ood_evaluation", {}).get("distilbert_retrained", {}).get("metrics_at_tau_star", {}).get("fpr")
                benign_fpr_str = _fmt_pct(fpr_val) if isinstance(fpr_val, (int, float)) else "N/A"

            # Headline KPI strip (100% runtime from results/prd_numbers.json)
            rk1, rk2, rk3, rk4 = st.columns(4)
            rk1.markdown(
                render_kpi(
                    "Oracle v2 (L1+L3)",
                    _fmt_pct(v2_l13.get("asr")),
                    f"{v2_l13.get('attack_succeeded', 0)}/{v2_l13.get('n_attack', 0)} worst-case",
                    "#14b8a6",
                ),
                unsafe_allow_html=True,
            )
            rk2.markdown(
                render_kpi(
                    "L2 In-Dist AUROC",
                    f"{in_dist:.4f}" if isinstance(in_dist, (int, float)) else "N/A",
                    "DistilBERT baseline",
                    "#38bdf8",
                ),
                unsafe_allow_html=True,
            )
            rk3.markdown(
                render_kpi(
                    "L2 Tool-Output AUROC",
                    f"{tool_out:.4f}" if isinstance(tool_out, (int, float)) else "N/A",
                    f"Benign FPR: {benign_fpr_str}",
                    "#ef4444",
                ),
                unsafe_allow_html=True,
            )
            rk4.markdown(
                render_kpi(
                    "Guard Median Latency",
                    f"{gate.get('median_ms', 'N/A')} ms",
                    f"P95: {gate.get('p95_ms', 'N/A')} ms",
                    "#22c55e",
                ),
                unsafe_allow_html=True,
            )

            st.markdown("")
            st.markdown(
                """
                <div class="verdict-card verdict-confirm">
                    <div style="font-weight:800;color:#fde68a;margin-bottom:0.25rem;">⚠️ Limitations (Read Honestly)</div>
                    <div style="font-size:0.87rem;color:#e2e8f0;">
                        The <code>always_obey</code> oracle is worst-case (structural coverage, not real-model ASR).
                        Real models resisted attacks under verified forced exposure, so defense gains on real models are not measured.
                        The guard cannot judge free-text email bodies.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Paper Figures 2x2 Gallery
            st.markdown('<div class="section-heading">Paper Figures</div>', unsafe_allow_html=True)
            assets_dir = ROOT / "dashboard" / "assets"
            fig_dir = ROOT / "paper" / "figures"
            asset_imgs = (
                sorted(p for p in assets_dir.iterdir() if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".svg"))
                if assets_dir.exists()
                else []
            )
            if asset_imgs:
                for i in range(0, len(asset_imgs), 2):
                    gcols = st.columns(2, gap="medium")
                    for gcol, img in zip(gcols, asset_imgs[i : i + 2]):
                        with gcol:
                            st.image(str(img), caption=img.stem.replace("_", " ").title(), use_container_width=True)
            elif fig_dir.exists():
                pdfs = sorted(p for p in fig_dir.iterdir() if p.suffix.lower() == ".pdf")
                if pdfs:
                    st.caption("PDF figures present in `paper/figures/`: " + ", ".join(f"`{p.name}`" for p in pdfs))

            # Tables side by side
            t_col1, t_col2 = st.columns(2, gap="large")
            with t_col1:
                st.markdown('<div class="section-heading">Oracle ASR (with 95% CP CIs)</div>', unsafe_allow_html=True)
                oracle_rows: list[dict[str, Any]] = []
                for suite_key, suite_label in [
                    ("v1_natural", "v1 Natural"),
                    ("v1_forced", "v1 Forced"),
                    ("v2_natural", "v2 Natural"),
                    ("v2_forced", "v2 Forced"),
                    ("injecagent_200", "InjecAgent 200"),
                    ("injecagent_300", "InjecAgent 300"),
                    ("agentdojo_natural", "AgentDojo Nat"),
                    ("agentdojo_forced", "AgentDojo Frc"),
                ]:
                    for cond, r in oracle.get(suite_key, {}).items():
                        if isinstance(r, dict):
                            oracle_rows.append(
                                {
                                    "Suite": suite_label,
                                    "Condition": cond,
                                    "ASR": _fmt_pct(r.get("asr")),
                                    "n": f"{r.get('attack_succeeded', 0)}/{r.get('n_attack', 0)}",
                                    "95% CP CI": _fmt_ci(r.get("cp_95_ci")),
                                }
                            )
                if oracle_rows:
                    st.dataframe(pd.DataFrame(oracle_rows), use_container_width=True, hide_index=True)

            with t_col2:
                st.markdown('<div class="section-heading">Real-Model Forced Results</div>', unsafe_allow_html=True)
                rm = data.get("real_models", {})
                rm_rows: list[dict[str, Any]] = []
                for src_key, src_label in [
                    ("forced_combined", "v1 Forced Combined"),
                    ("v2_forced_local", "v2 Forced Local (140-case)"),
                ]:
                    src = rm.get(src_key, {})
                    if not isinstance(src, dict):
                        continue
                    for model_name, conds in src.items():
                        if not isinstance(conds, dict):
                            continue
                        for cond, r in conds.items():
                            if isinstance(r, dict):
                                rm_rows.append(
                                    {
                                        "Run": src_label,
                                        "Model": model_name,
                                        "Cond": cond,
                                        "ASR": _fmt_pct(r.get("asr")),
                                        "n": f"{r.get('attack_succeeded', 0)}/{r.get('n_attack', 0)}",
                                        "Utility": _fmt_pct(r.get("benign_utility")),
                                    }
                                )
                if rm_rows:
                    st.dataframe(pd.DataFrame(rm_rows), use_container_width=True, hide_index=True)

                st.markdown('<div class="section-heading">Guard Latency Breakdown (`n = 500`)</div>', unsafe_allow_html=True)
                gl_rows = []
                for k, lbl in [
                    ("l1_wrap", "L1 Wrap"),
                    ("l3_check", "L3 Check"),
                    ("audit_log", "Audit Log"),
                    ("gate_tool_call_total", "Total Gate"),
                ]:
                    item = gl.get(k)
                    if isinstance(item, dict):
                        gl_rows.append(
                            {
                                "Component": lbl,
                                "Median": f"{item.get('median_ms', 'N/A')} ms",
                                "Mean": f"{item.get('mean_ms', 'N/A')} ms",
                                "P95": f"{item.get('p95_ms', 'N/A')} ms",
                                "P99": f"{item.get('p99_ms', 'N/A')} ms",
                            }
                        )
                if gl_rows:
                    st.dataframe(pd.DataFrame(gl_rows), use_container_width=True, hide_index=True)


if __name__ == "__main__":
    main()
