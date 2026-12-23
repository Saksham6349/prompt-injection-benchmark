# Guard Latency Benchmark

- **Measured calls**: 500 (50 warm-up calls discarded)

| Component | n | Median (ms) | Mean (ms) | P95 (ms) | P99 (ms) |
|---|---:|---:|---:|---:|---:|
| L1 Wrap (`wrap_tool_output`) | 500 | 0.1269 | 0.3527 | 0.4657 | 3.8309 |
| L3 Check (`check_tool_call`) | 500 | 3.0490 | 4.8859 | 21.4121 | 40.1691 |
| Audit Log (`log_event`) | 500 | 1.7428 | 3.5654 | 15.0699 | 36.5081 |
| Total (`gate_tool_call`) | 500 | 4.9451 | 9.3983 | 34.2443 | 92.1524 |
