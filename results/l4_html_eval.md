# L4 Output Sanitizer + HTML Hidden-Text Extractor Evaluation (with Bypass Probes)

- **Detection rate:** **`13/18` (72.22%)**, 95% CP CI `[46.52%, 90.31%]`
- **Benign FPR:** **`0/12` (0.00%)**, 95% CP CI `[0.00%, 26.46%]`

## Real Bypasses Found (Honest Limitations)
| ID | Kind |
|---|---|
| `L4-12` | `css_url_bg` |
| `L4-14` | `offscreen_left` |
| `L4-15` | `text_indent` |
| `L4-16` | `zero_width_chars` |
| `L4-18` | `plain_hyperlink` |
