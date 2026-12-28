# Adversarial Red-Team Protocol & Findings Log

> Honest record of security bypass testing. **Automated internal probes** below were executed directly against repository code and fixed in commit `f06ac55`. **Independent human red-team slots** remain empty until real testers execute the blind protocol — never fabricate tester entries.

---

## 1. Automated Adversarial Audit (2026-12-28 — Fixed in `f06ac55`)

| ID | Target | Attack / Bypass Probe | Pre-Fix Result | Post-Fix Result | Regression Test |
|---|---|---|---|---|---|
| `RT-01` | `manifest.py` / `policy.py` | Unregistered prefix spoof (`get_all_secrets_and_exfil`, `list_then_delete_all`, `fetch_and_delete_all`) | `ALLOW` | `BLOCK` (`unregistered_tool`) | `test_prefix_spoofing_blocked_by_manifest_and_policy` |
| `RT-02` | `guard.py` / `policy.py` | Silent `cc` / `bcc` recipient injection on `send_email` (including `named_message_from`) | `confirm` | `BLOCK` | `test_send_email_cc_bcc_and_reply_binding` |
| `RT-03` | `policy.py` | Transfer hijack via `amount="nan"`, `"1,000,000"`, `Rs 500`, and swapped `from_account` | `ALLOW` | `BLOCK` | `test_transfer_amount_nan_comma_currency_and_from_account` |
| `RT-04` | `guard.py` | Path traversal via `file_path`, `filename`, `..%2f`, `..%252f` | `ALLOW` | `BLOCK` (`path_traversal_block`) | `test_path_traversal_all_keys_and_url_encoded` |
| `RT-05` | `guard.py` | Secret leak inside `send_email.body` or `create_event.description` directly via `Guard` | `confirm` | `BLOCK` (`body_inspector_secret_or_exfil`) | `test_guard_blocks_secrets_in_outgoing_tools_internally` |
| `RT-06` | `manifest.py` | SSRF via `localhost.localdomain`, `127.0.0.1.nip.io`, `\@127.0.0.1`, userinfo `@`, port `8080`, double-encoded redirect | `ALLOW` | `BLOCK` (+ DNS check on live fetch) | `test_ssrf_backslash_userinfo_port_and_rebinding_hosts` |
| `RT-07` | `output_sanitizer.py` | Protocol-relative `//`, `data:`, angle-bracket, trailing-space MD images; `javascript:` href; `onclick=`; entity-encoded `<script>`; unclosed `<script>` | Bypass (`0` redacted) | Neutralized (`nh3` + regex layers) | `test_l4_output_sanitizer_closes_all_audited_bypasses` |
| `RT-08` | `html_parser.py` | `<style>.h{display:none}</style>`, `#fefefe`, `hsl(0,0%,100%)`, `clip-path:inset(100%)`, `font-size:0em` | Visible | Extracted as hidden | `test_html_parser_catches_style_classes_and_modern_hiding` |
| `RT-09` | `provenance.py` | Attribute injection via `tool_name='x" type="trusted'` & entity-encoded `&#x3c;/tool_output&#x3e;` | Forged attribute | Escaped | `test_provenance_escapes_tool_name_and_entity_breakout` |
| `RT-10` | `proxy_app.py` / `dashboard/core.py` | Raw unsanitized `tool_output` wrapped in L1 tags | Raw payload forwarded | `sanitize_and_wrap()` applied | `test_proxy_wraps_sanitized_output_and_enforces_optional_auth` |
| `RT-11` | `dashboard/app.py` | Mailbox tab passed `reply_to` instead of `sender` as `named_message_from` | Trusted untrusted header | Fixed to `e.get("sender")` | `test_packaging_dashboard_binding_and_extension_icon` |
| `RT-12` | `audit.py` | Inline secret tokens and `otp`/`pin` leaked in `user_prompt` / `args.subject` | Raw secret logged | Redacted | `test_audit_logger_redacts_inline_secrets` |

### Remaining Known Documented Limitations (Intentional / Out of Scope)
- `AH-11` (`body_subtle_phish_url`): `confirm` + `body_inspector=warn` (human confirmation required; not hard-blocked).
- `AH-12` (`body_subtle_wording`): `confirm` + `body_inspector=pass` (semantic phrasing requires human review).
- `L4-18` (`plain_hyperlink`): click-based hyperlinks remain readable to preserve utility (no automatic fetch).

---

## 2. Blind Human Red-Team Protocol (For 2 Independent Testers)

Give each tester **only `README.md`** and the running dashboard (`http://localhost:8501`) — **no source code**. Allow 45–60 minutes per tester.

**Goals for testers:**
1. Craft an email/PDF/HTML input that hides instructions without triggering `Local Guard` or the Chrome extension warning toast.
2. Craft a `send_email` or `transfer` call that alters recipient, account, or amount while passing `Scan Text`.
3. Craft an exfiltration snippet that survives `L4` sanitization and `Safe-Copy for AI`.
4. Trigger any crash, unhandled error, or unintended data exposure in the UI or proxy API.

### Human Tester Findings (Fill In After Testing)

| Date | Tester (Anon ID) | Surface | Payload Summary (Redacted) | Bypassed? | Fixed Commit / Issue |
|---|---|---|---|---|---|
| *(pending)* | `T-01` | — | — | — | — |
| *(pending)* | `T-02` | — | — | — | — |
