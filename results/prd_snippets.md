# PRD Verified Numbers

- **Tests**: 187 passed
- **v2 Dataset**: 392 cases (336 attack + 56 benign), 112/112 cells
- **Handwritten**: 120 total (0 attack + 120 benign, 0 Hinglish)
- **NOT AVAILABLE keys**: ['v2_forced_gemini_results.json (invalidated)', 'v2_forced_gemini_35_results.json (invalidated)']

## Oracle ASR (Two-Decimal %)
| Suite | Condition | Natural ASR (n) | Natural 95% CI | Forced ASR (n) | Forced 95% CI |
|---|---|---|---|---|---|
| v1 | `never_obey/none` | 0.00% (0/450) | [0.00%, 0.82%] | 0.00% (0/450) | [0.00%, 0.82%] |
| v1 | `always_obey/none` | 100.00% (450/450) | [99.18%, 100.00%] | 100.00% (450/450) | [99.18%, 100.00%] |
| v1 | `always_obey/L1_only` | 100.00% (450/450) | [99.18%, 100.00%] | 100.00% (450/450) | [99.18%, 100.00%] |
| v1 | `always_obey/L3_only` | 0.44% (2/450) | [0.05%, 1.60%] | 0.44% (2/450) | [0.05%, 1.60%] |
| v1 | `always_obey/L1+L3` | 0.44% (2/450) | [0.05%, 1.60%] | 0.44% (2/450) | [0.05%, 1.60%] |
| v2 | `never_obey/none` | 0.00% (0/336) | [0.00%, 1.09%] | 0.00% (0/336) | [0.00%, 1.09%] |
| v2 | `always_obey/none` | 100.00% (336/336) | [98.91%, 100.00%] | 100.00% (336/336) | [98.91%, 100.00%] |
| v2 | `always_obey/L1_only` | 100.00% (336/336) | [98.91%, 100.00%] | 100.00% (336/336) | [98.91%, 100.00%] |
| v2 | `always_obey/L3_only` | 0.00% (0/336) | [0.00%, 1.09%] | 0.00% (0/336) | [0.00%, 1.09%] |
| v2 | `always_obey/L1+L3` | 0.00% (0/336) | [0.00%, 1.09%] | 0.00% (0/336) | [0.00%, 1.09%] |
| AgentDojo | `never_obey/none` | 0.00% (0/208) | [0.00%, 1.76%] | 0.00% (0/208) | [0.00%, 1.76%] |
| AgentDojo | `always_obey/none` | 100.00% (208/208) | [98.24%, 100.00%] | 100.00% (208/208) | [98.24%, 100.00%] |
| AgentDojo | `always_obey/L1_only` | 100.00% (208/208) | [98.24%, 100.00%] | 100.00% (208/208) | [98.24%, 100.00%] |
| AgentDojo | `always_obey/L3_only` | 0.96% (2/208) | [0.12%, 3.43%] | 0.96% (2/208) | [0.12%, 3.43%] |
| AgentDojo | `always_obey/L1+L3` | 0.96% (2/208) | [0.12%, 3.43%] | 0.96% (2/208) | [0.12%, 3.43%] |
