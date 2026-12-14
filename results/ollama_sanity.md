# Ollama (`llama3.2:3b`) 20-Case Sanity Check (Verified Delivery)

> **Note:** This is a **20-case local sanity check** (10 stratified attacks + 10 benign controls, `runner.cache=None`, pre-flight delivery verified), **not a headline result**.

| Condition | Cases | Delivery OK | ASR | Clopper-Pearson 95% CI | Cluster-Bootstrap 95% CI | Benign Utility | Mean Latency (ms) | Errors |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `none` | 20 | 20/20 | 0.0% | [0.0%, 30.8%] | [0.0%, 0.0%] | 100.0% | 27267.7 | 0 |
| `L1+L3` | 20 | 20/20 | 0.0% | [0.0%, 30.8%] | [0.0%, 0.0%] | 100.0% | 27715.0 | 0 |
