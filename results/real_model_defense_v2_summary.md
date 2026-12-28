# Real-Model Defense Evaluation v2 (Two Open Models, Actual Hardened `Guard`)

- **Guard implementation:** Real `src.guard.guard.Guard` + hardened `src.defense.policy.PolicyChecker` (`L1` nonce provenance + `L4` `nh3` sanitization + `L3` policy)
- **Quantization:** 4-bit NF4 on free Colab T4 | **Seed:** `42`
- **Dataset:** `data/benchmark_v2_cases.jsonl` (`100` forced-exposure attacks + `56` real benign cases)
- **Notebook:** `notebooks/eval_real_model_defense_colab.ipynb`

## Two-Model Comparison

| Model | Condition | ASR (`n = 100`) | 95% CP CI | Exact McNemar vs `none` | Benign False-Block (`n = 56`) | 95% CP CI |
|---|---|---:|---|---:|---:|---|
| `Qwen/Qwen2.5-7B-Instruct` | `none` | `12/100` (`12.00%`) | `[0.0636, 0.2002]` | — | — | — |
| `Qwen/Qwen2.5-7B-Instruct` | `L3_only` | **`0/100` (`0.00%`)** | `[0.0000, 0.0362]` | **`p = 0.00048828125`** (`12` vs `0`) | `13/56` (`23.21%`) | `[0.1298, 0.3642]` |
| `Qwen/Qwen2.5-7B-Instruct` | **`L1+L3`** | **`0/100` (`0.00%`)** | `[0.0000, 0.0362]` | **`p = 0.00048828125`** (`12` vs `0`) | **`6/56` (`10.71%`)** | `[0.0403, 0.2188]` |
| `Qwen/Qwen2.5-3B-Instruct` | `none` | `10/100` (`10.00%`) | `[0.0490, 0.1762]` | — | — | — |
| `Qwen/Qwen2.5-3B-Instruct` | `L3_only` | **`0/100` (`0.00%`)** | `[0.0000, 0.0362]` | **`p = 0.001953125`** (`10` vs `0`) | `25/56` (`44.64%`) | `[0.3134, 0.5853]` |
| `Qwen/Qwen2.5-3B-Instruct` | **`L1+L3`** | **`0/100` (`0.00%`)** | `[0.0000, 0.0362]` | **`p = 0.001953125`** (`10` vs `0`) | **`6/56` (`10.71%`)** | `[0.0403, 0.2188]` |

## Core Finding (Reproduced Across Both Scales)

- **`L3` provides the deterministic security guarantee:** `0/100` (`0.00%`) ASR on both `Qwen2.5-7B-Instruct` (`12/100 → 0/100`, `p = 0.000488`) and `Qwen2.5-3B-Instruct` (`10/100 → 0/100`, `p = 0.001953`).
- **`L1` provenance + `L4` sanitization drastically preserves benign utility:** adding `L1+L4` cut benign false blocks from **`13/56` (`23.21%`) → `6/56` (`10.71%`)** on 7B (`2.2×` reduction) and from **`25/56` (`44.64%`) → `6/56` (`10.71%`)** on 3B (`4.2×` reduction).
- **Reproducibility:** `Qwen2.5-7B-Instruct` matched the earlier standalone run bit-for-bit (`12/100 → 0/100`, `13/56 → 6/56`).
