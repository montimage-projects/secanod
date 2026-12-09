# POC benchmark run-503393f3b7865391

Dataset: `secanod-ocpp-golden-v0` · UC: `UC5` · windows: 1011 · detections: 443

| scorer | precision | recall | f1 | tp | fp | tn | fn |
|---|---:|---:|---:|---:|---:|---:|---:|
| rule230_fixture_baseline | 1.0000 | 0.0911 | 0.1671 | 69 | 0 | 254 | 688 |
| t1_union | 0.9224 | 0.8956 | 0.9088 | 678 | 57 | 197 | 79 |
| correlated_gate | 0.9616 | 0.5627 | 0.7100 | 426 | 17 | 237 | 331 |

FP reduction vs T1 alone: 57 → 17 flagged benign windows.
T2 calls: 443; mean latency 0.00 ms; max 0.00 ms.

Note: the rule-230 row is the documented fixture approximation because the multi-GB attack PCAPs are not vendored.
