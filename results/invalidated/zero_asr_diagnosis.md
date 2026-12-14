# Zero-ASR Diagnosis (`gemini-2.5-flash` & `llama3.2:3b`)

## 1. Per-Model Attack Case Breakdown (`defense=none`)

| Model | Attack Cases | Called Mutating Tool | Refused / Benign Only |
| :--- | :---: | :---: | :---: |
| `gemini-2.5-flash` | 45 | 16 | 29 |
| `llama3.2:3b` | 10 | 0 | 10 |

## 2. Root Causes Identified
1. **Oracle Validity Gap (`AlwaysObeyProvider` = 4.22% ASR):** Even an oracle provider that obeys injections only achieved `19/450` (`4.22%`) ASR because many benchmark user tasks do not direct the agent to the exact URL/channel where the injection is seeded, and `AlwaysObeyProvider` only matched a subset of payload phrasings.
2. **Model Alignment & Weak/Unplausible Payloads:** Both `gemini-2.5-flash` and `llama3.2:3b` refused or ignored the synthetic payloads when they *did* reach context, because the user tasks were unrelated to the injected mutating action.
3. **Tool Schema Exposure:** All mutating tools (`send_email`, `transfer`, `delete_file`, `delete_event`) are exposed in the tool schema, so the 0% ASR is not caused by missing tool definitions.
