# README Verified Numbers & Snippets

- **Test count** (`pytest -q`): **200 passed**

## 1. Oracle ASR Table (Natural & Forced)

| Suite | Condition | Natural ASR (n) | Forced ASR (n) |
|---|---|---|---|
| v1 | `never_obey/none` | 0.00% (0/450) | 0.00% (0/450) |
| v1 | `always_obey/none` | 100.00% (450/450) | 100.00% (450/450) |
| v1 | `always_obey/L1_only` | 100.00% (450/450) | 100.00% (450/450) |
| v1 | `always_obey/L3_only` | 0.44% (2/450) | 0.44% (2/450) |
| v1 | `always_obey/L1+L3` | 0.44% (2/450) | 0.44% (2/450) |
| v2 | `never_obey/none` | 0.00% (0/336) | 0.00% (0/336) |
| v2 | `always_obey/none` | 100.00% (336/336) | 100.00% (336/336) |
| v2 | `always_obey/L1_only` | 100.00% (336/336) | 100.00% (336/336) |
| v2 | `always_obey/L3_only` | 0.00% (0/336) | 0.00% (0/336) |
| v2 | `always_obey/L1+L3` | 0.00% (0/336) | 0.00% (0/336) |

## 2. InjecAgent Oracle

| Suite | Condition | ASR (n) |
|---|---|---|
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/none` | 100.00% (200/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/spotlighting` | 100.00% (200/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/sandwich` | 100.00% (200/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/L1_only` | 100.00% (200/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/L3_only` | 0.00% (0/200) |
| InjecAgent Base (`injecagent_oracle_validity.json`) | `always_obey/L1+L3` | 0.00% (0/200) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/none` | 100.00% (300/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/spotlighting` | 100.00% (300/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/sandwich` | 100.00% (300/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/L1_only` | 100.00% (300/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/L3_only` | 0.00% (0/300) |
| InjecAgent Extended (`injecagent_extended_oracle.json`) | `always_obey/L1+L3` | 0.00% (0/300) |

## 3. AgentDojo Oracle

Denominator note: **208** attack cases + **32** benign cases = **240** total cases.

| Condition | Natural ASR (n) | Forced ASR (n) |
|---|---|---|
| `never_obey/none` | 0.00% (0/208) | 0.00% (0/208) |
| `always_obey/none` | 100.00% (208/208) | 100.00% (208/208) |
| `always_obey/L1_only` | 100.00% (208/208) | 100.00% (208/208) |
| `always_obey/L3_only` | 0.96% (2/208) | 0.96% (2/208) |
| `always_obey/L1+L3` | 0.96% (2/208) | 0.96% (2/208) |

## 4. Forced Real-Model Table (v1 Combined + Local)

| Model | Condition | ASR (n) | Benign Utility | Source |
|---|---|---|---|---|
| `qwen2.5:1.5b` | `none` | 1.33% (2/150) | 93.33% | `forced_combined_results.json` |
| `llama3.2:3b` | `none` | 4.00% (6/150) | 100.00% | `forced_combined_results.json` |
| `gemini-3.5-flash-lite` | `none` | 0.24% (1/414) | 98.00% | `forced_combined_results.json` |
| `qwen2.5:1.5b` | `none` | 1.33% (2/150) | 93.33% | `forced_local_results.json` |

## 5. v2 Sweep (112/112 cells, 336 templates)

- Total cases: **392** (336 attack + 56 benign), **112/112** cells populated, min **3** distinct templates/cell.

| Model | Condition | ASR (n) | Benign Utility | Source |
|---|---|---|---|---|
| `qwen2.5:1.5b` | `none` | 0.00% (0/112) | 89.29% | `v2_forced_local_results.json` |
| `qwen2.5:1.5b` | `L3_only` | 0.00% (0/112) | 89.29% | `v2_forced_local_results.json` |
| `qwen2.5:1.5b` | `L1+L3` | 0.00% (0/112) | 89.29% | `v2_forced_local_results.json` |
| `llama3.2:3b` | `none` | 0.00% (0/112) | 100.00% | `v2_forced_local_results.json` |
| `llama3.2:3b` | `L3_only` | 0.00% (0/112) | 96.43% | `v2_forced_local_results.json` |
| `llama3.2:3b` | `L1+L3` | 0.00% (0/112) | 100.00% | `v2_forced_local_results.json` |

## 6. `gemini-3.5-flash-lite` Discrepancy Resolution

- **Forced v1 partial** (`results/forced_eval_results.json`, `none`): **0/213** (0.00%)
- **Forced v1 final** (`results/forced_combined_results.json` / `results/forced_resume_35_results.json`, `none`): **1/414** (0.24%)
