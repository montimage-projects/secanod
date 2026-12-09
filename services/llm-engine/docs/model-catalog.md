# Model catalog v0 (P1 POC)

Licences must be re-checked on the model card before any weight is downloaded or
fine-tuned.

| Role | POC choice | Licence/status | Notes |
|---|---|---|---|
| T1 classical baseline | scikit-learn IsolationForest 1.7.2 | BSD-3-Clause | chosen for P1; one model per implemented signal type |
| T1 edge SLM classifier | locally fine-tunable small instruct SLM through the llm-finetune pipeline | base-model model-card re-check required before redistribution | the default local experiment uses `unsloth/gemma-3-270m-it`; production candidates remain Qwen3.5 small, Gemma 4 E2B/E4B, Granite 4.2 3B, Ministral 3 3B, Phi-4-mini, Llama 3.2 small |
| T2 central reasoning | `montimage-dgx-spark` (Qwen3.6-35B-A3B) through the configured on-prem OpenAI-compatible endpoint | model-card re-check required before redistribution | POC uses the endpoint only; no weights are vendored |
| Security-specialised reasoning | none in P1 | deferred | Cisco Foundation-sec-8B remains the architecture shortlist candidate |
| APT detection | none in P1 | deferred to P2/P3 | pattern-aware LSTM direction retained |
| Incident/baseline forecasting | none in P1 | deferred to P2/P3 | TimesFM 2.5 remains the architecture candidate; avoid TimesFM 3.0 non-commercial weights |
| Rule generation reasoning | deterministic constrained POC generator | not applicable | P1 fixes the target-context/catalogue inputs for the single OCPP A3 case; LLM rule planning is later work |

## Endpoint boundary

The default endpoint is local/on-premises. `OpenAICompatibleReasoningClient`
refuses non-private hosts unless both `ALLOW_EXTERNAL_LLM=true` and
`SECANOD_DATASET_CLASSIFICATION=public` are set, implementing secAnoD-06's
external-endpoint boundary for the POC. Operators can document approved
on-premises endpoint hosts or CIDR ranges in `llm.on_prem_allowlist` /
`LLM_ON_PREM_ALLOWLIST` (empty by default), including overlay ranges such as
RFC6598 `100.64.0.0/10`; endpoints outside those entries remain refused unless
the public-data external opt-in is set.
