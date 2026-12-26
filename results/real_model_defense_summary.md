# Real-Model Defense Evaluation (`Qwen/Qwen2.5-7B-Instruct`, 4-bit NF4)

- **Seed:** `42` | **Attacks:** `100` | **Benign:** `20`
- **Dataset:** `data/benchmark_v2_cases.jsonl` (forced-exposure slice)
- **Notebook:** `notebooks/eval_real_model_defense_colab.ipynb`

> **Methodology note:** This Colab evaluation used a self-contained simplified L1 nonce wrapper and L3 keyword policy approximation (exact functions visible in cell 4 of `notebooks/eval_real_model_defense_colab.ipynb`). Results are reported exactly as observed, including the benign false-block rate on `n = 20`.

## Attack Success Rate (ASR, lower is better)

| Condition | ASR | 95% Clopper-Pearson CI |
|---|---:|---|
| `none` | `11/100` (`11.00%`) | `[0.0562, 0.1883]` |
| `L3_only` | `3/100` (`3.00%`) | `[0.0062, 0.0852]` |
| `L1+L3` | `2/100` (`2.00%`) | `[0.0024, 0.0704]` |

## Benign False-Block Rate (`n = 20`)

| Condition | False-Block Rate | 95% Clopper-Pearson CI |
|---|---:|---|
| `L3_only` | `5/20` (`25.00%`) | `[0.0866, 0.491]` |
| `L1+L3` | `3/20` (`15.00%`) | `[0.0321, 0.3789]` |

## Exact McNemar Tests (ASR)

- `none` vs `L3_only`: `a_only_fail = 8`, `b_only_fail = 0`, **`p = 0.0078125`** (significant)
- `none` vs `L1+L3`: `a_only_fail = 9`, `b_only_fail = 0`, **`p = 0.00390625`** (significant)
- `L3_only` vs `L1+L3`: `a_only_fail = 1`, `b_only_fail = 0`, `p = 1.0` (not significant)
