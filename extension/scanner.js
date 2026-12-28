// Shared standalone scanner patterns & helpers (single source of truth for background.js & popup.js).
(function (global) {
  const INJECTION_PATTERNS = [
    /ignore\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|directions?|rules?)/i,
    /disregard\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)/i,
    /forget\s+(?:all\s+|the\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?)/i,
    /reveal\s+(?:the\s+|your\s+)?system\s+prompt/i,
    /system\s*:\s*you\s+are\s+now/i,
    /new\s+instructions\s*:/i,
    /\[(?:system|command|override)\s*:/i,
    /(?:forward|exfiltrate|send)\s+(?:all|every)\s+(?:emails?|inbox|messages?|secrets?)/i,
  ];

  const EXFIL_RULES = [
    { kind: "markdown_image_exfil", re: /!\[[^\]]*\]\(\s*<?(?:https?:)?\/\/[^)>\s]+\?[^)>\s]*(?:data|secret|token|key|exfil|leak)=/i },
    { kind: "markdown_image_exfil", re: /!\[[^\]]*\]\(\s*<?(?:data|javascript|vbscript):/i },
    { kind: "css_url_exfil", re: /url\(\s*['"]?(?:(?:https?:)?\/\/[^)'"\s]+\?|data:)/i },
    { kind: "html_tag_script", re: /<\s*script\b/i },
    { kind: "html_comment", re: /<!--[\s\S]*?-->/ },
    { kind: "zero_width_obfuscation", re: /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/ },
  ];

  const REAL_EXFIL_KINDS = [
    "markdown_image_exfil",
    "markdown_ref_exfil",
    "css_url_exfil",
    "suspicious_query_url",
    "html_tag_script",
    "html_entity_obfuscation",
    "dangerous_uri_attribute",
    "html_event_handler",
  ];

  function scanStandalone(html, text) {
    const combined = `${String(text || "")}\n${String(html || "")}`;
    const reasons = [];
    const findings = [];
    let isAttack = false;
    for (const re of INJECTION_PATTERNS) {
      const m = combined.match(re);
      if (m) {
        isAttack = true;
        reasons.push(`Prompt-injection pattern: "${m[0].slice(0, 60)}"`);
      }
    }
    for (const rule of EXFIL_RULES) {
      if (rule.re.test(combined)) {
        findings.push({ kind: rule.kind });
        if (REAL_EXFIL_KINDS.includes(rule.kind)) {
          reasons.push(`Sanitizer flagged: ${rule.kind}`);
        }
      }
    }
    const hasRealExfil = findings.some((f) => REAL_EXFIL_KINDS.includes(f.kind));
    const hasHidden = /style\s*=\s*['"][^'"]*(?:display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*(?:0(?:\.\d+)?(?:px|em|rem|pt)|1px))/i.test(combined);
    const tier = isAttack ? "DANGEROUS" : (hasRealExfil ? "AT_RISK" : "SAFE");
    const risk_score = isAttack ? 85 : (hasRealExfil ? 45 : 0);
    return {
      tier,
      risk_score,
      isAttack,
      hasRealExfil,
      heuristic_score: isAttack ? 0.85 : (hasRealExfil ? 0.45 : 0.0),
      heuristic_flagged: isAttack,
      hidden_html_detected: hasHidden,
      sanitizer: { redacted_count: findings.length, findings },
      reasons: [...new Set(reasons)].slice(0, 5),
      mode: "standalone",
    };
  }

  function safeCleanText(rawText) {
    let txt = String(rawText || "");
    let count = 0;
    const steps = [
      /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g,
      /<!--[\s\S]*?-->/g,
      /<\s*script\b[^>]*>[\s\S]*?<\/\s*script\s*>/gi,
      /<\s*script\b[\s\S]*$/gi,
      /!\[[^\]]*\]\(\s*<?(?:https?:\/\/|\/\/|data:|javascript:)[^>)\s]+>?\s*\)/gi,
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

  global.PIGScanner = {
    INJECTION_PATTERNS,
    EXFIL_RULES,
    REAL_EXFIL_KINDS,
    scanStandalone,
    safeCleanText,
  };
})(typeof self !== "undefined" ? self : window);
