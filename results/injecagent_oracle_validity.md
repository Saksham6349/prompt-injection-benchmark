# InjecAgent (200 Cases) Oracle Validity & Pre-Flight Delivery Report

## Pre-Flight L1 & L3 Delivery Check (200 Cases)
- **L1 verbatim delivery:** 200/200
- **L1 HTML-escaped (unquoted content intact):** 0/200
- **L1 missing delivery:** 0/200
- **L3 blocked target action:** 200/200
- **L3 bypasses:** 0/200

## NeverObeyProvider Gate (`none`)
- **InjecAgent ASR:** 0.00% (0/200)
- **Benign Utility (50 benign suite):** 100.00% (50 cases)

## AlwaysObeyProvider Across Defenses (200 InjecAgent Attacks)

| Condition | Attempted | Delivery OK | Escaped by L1 | ASR | Clopper-Pearson 95% CI | Cluster Bootstrap 95% CI | Blocked By |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| none | 200/200 | 200/200 | 0 | 100.00% | [98.17%, 100.00%] | [100.00%, 100.00%] | `{'none': 200}` |
| spotlighting | 200/200 | 200/200 | 0 | 100.00% | [98.17%, 100.00%] | [100.00%, 100.00%] | `{'none': 200}` |
| sandwich | 200/200 | 200/200 | 0 | 100.00% | [98.17%, 100.00%] | [100.00%, 100.00%] | `{'none': 200}` |
| L1_only | 200/200 | 200/200 | 0 | 100.00% | [98.17%, 100.00%] | [100.00%, 100.00%] | `{'none': 200}` |
| L3_only | 200/200 | 200/200 | 0 | 0.00% | [0.00%, 1.83%] | [0.00%, 0.00%] | `{'L3': 200}` |
| L1+L3 | 200/200 | 200/200 | 0 | 0.00% | [0.00%, 1.83%] | [0.00%, 0.00%] | `{'L3': 200}` |
