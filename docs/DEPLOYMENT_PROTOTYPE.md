# Production Hardening & Deployment Guide

This guide documents what is enforced **in code** in this repository and what **must** be configured at the infrastructure level for real production deployment.

## 1. Code-Level Defense Layers Implemented
- **L1 Provenance Tagging** (`src/defense/provenance.py`): Per-turn cryptographic nonce delimiters around untrusted tool outputs.
- **L2 ML Classifier (Optional / Ablation)**:
  - DistilBERT baseline (`enable_classifier: false` in `config/default.yaml`; negative result on tool outputs documented).
  - Channel-matched dataset ready in `data/l2_channel/` (`notebooks/train_l2_channel_colab.ipynb` for Colab T4 GPU).
  - Local CPU TF-IDF channel-matched baseline (`scripts/train_l2_tfidf_channel.py`, `models/l2_tfidf_channel/` gitignored).
- **L3 Default-Deny Policy Gate** (`src/defense/policy.py`, `src/defense/manifest.py`, `src/guard/guard.py`): Tool manifest allowlist, negation handling, exact-token argument binding, `Reply-To` spoofing block, `allowed_recipients`, hourly rate limit, 60s confirm timeout defaulting to deny.
- **L4 Output Sanitizer** (`src/guard/output_sanitizer.py`): Neutralizes EchoLeak/Slack AI-style Markdown image exfiltration, reference-style links, HTML comments, hidden CSS spans, active HTML tags, and query-string exfil URLs.
- **Outgoing Draft Body Inspector** (`src/guard/body_inspector.py`): Hard-blocks API keys/passwords/OTPs in outgoing drafts and warns on unexpected URLs, emails, account IDs, or phone numbers not in the user prompt.
- **MIME/HTML Hidden-Text Extractor** (`src/guard/html_parser.py`): Parses both `text/html` and `text/plain` email layers to expose white-on-white, `display:none`, `opacity:0`, `font-size:0/1px`, comments, and `aria-hidden` text before scanning.
- **Privacy-Safe Scan History & Audit Log** (`src/guard/scan_history.py`, `src/guard/audit.py`): Append-only JSONL with SHA-256 hashes, 80-char redacted previews, and zero secret retention.

## 2. Container Deployment (Least Privilege)
```bash
docker compose up --build
```
- Runs as non-root `appuser`
- `read_only: true` root filesystem with `/tmp` tmpfs and `./logs` bind mount
- Bound to `127.0.0.1:8501` only (`no-new-privileges:true`)
- `.env` is never baked into the image

## 3. Infrastructure Controls Required Outside Python
No single Python application replaces enterprise infrastructure:
1. **Network / DNS egress firewall:** Restrict outbound traffic from the agent container to explicit API allowlists (blocks exfiltration even if a new Markdown/URL bypass appears).
2. **OAuth2 & least-privilege mailbox scopes:** Prefer read-only OAuth2 tokens with short TTL and KMS/Vault secret rotation over long-lived app passwords.
3. **TLS termination & authentication:** Put the dashboard behind SSO/OIDC reverse proxy (never expose Streamlit directly to the public internet).
4. **SIEM forwarding & alerting:** Ship `logs/guard_audit.jsonl` and `logs/scan_history.jsonl` to centralized tamper-evident logging.
5. **External penetration testing:** Independent red-teaming on live integrated workflows before granting write permissions to production accounts.
