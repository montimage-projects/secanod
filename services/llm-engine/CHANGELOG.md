# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No version has been released yet.

## [Unreleased]

### Added

- Native MMT CSV report-line parsing for offline normalisation and streaming `payload.report` strings, a public-probe-output fixture, and the exact `secanod.int.events` producer/adaptor contract in the README.
- Streaming consumption of operator FP/FN feedback from the configurable `secanod.int.feedback` topic, validated against the secanod-api-gateway `AlertFeedbackSubmitted` envelope and recorded through counters plus structured JSON logs without joining detection windows.
- Streaming Kafka consumption of envelope-form MMT reports from `secanod.int.events`, streaming correlation, and schema-valid O5 publication to `secanod.int.detections`; the runtime image now includes the existing optional `confluent-kafka` extra and starts `consume` by default.
- Offline llm-finetune preparation/run commands, a file-backed model registry with model cards, synthetic fine-tuning fixtures, and registered-model benchmarking through a local inference endpoint.
- Design pack: README, PRD, architecture, phased tasks, integration and verification plans.
- Python 3.11 POC project with uv, ruff, pytest and a runtime container image.
- Frozen POC contracts (envelope, O5–O8 JSON schemas) and input fixtures.
- POC detection pipeline: OCPP flow and MMT report normalisation, reproducible windows, IsolationForest T1 detectors, the two-indicator correlation gate, mock or on-premises LLM reasoning, and O5 output to local topic files.
- Per-use-case configuration scoping for signal types, protocols and threat classes, with configuration-only boundary changes for secAnoD-09.
- Constrained OCPP Heartbeat-flood rule generation with a plugin-aware MMT builder image.
- Golden-set benchmark (`secanod-llm-engine benchmark`) and the committed POC benchmark report.
- Pre-commit hooks and CI quality gates (check-toml, large files, debug statements; Python version matrix).
- Static analysis workflow: semgrep, gitleaks over full history, osv-scanner on `uv.lock`.
- Verify skill and feature map (`.agents/skills/verify/`).
- `AGENTS.md` agent instructions and IDD configuration (`.idd.yml`).
- Apache-2.0 license, security policy, code of conduct, contributing guide, issue and pull request templates, Dependabot for GitHub Actions.

### Changed

- Secret scanning excludes dataset checksums and ignores one documented false positive (a public RFC 6455 example nonce).

### Fixed

- Make offline `detect` process CSV input incrementally in bounded chunks and append schema-valid detections as windows complete, so interrupted runs leave valid partial JSONL. Replay uses a bounded event-time lateness horizon; input ordered within that horizon keeps the same output as the batch pipeline without retaining the whole CSV.
- Recognise operator-approved on-premises LLM endpoint hosts and CIDR ranges through `llm.on_prem_allowlist` / `LLM_ON_PREM_ALLOWLIST` (empty by default), so RFC6598 overlay endpoints such as `100.64.0.0/10` no longer require the external-endpoint opt-in.
- Package the frozen JSON schemas in the runtime wheel so containerised contract validation does not depend on the source-checkout layout.
- Count out-of-range MMT report timestamps as malformed input lines instead of crashing normalisation.
- Include events in every overlapping window that contains them when the window length is not a multiple of the step.
- Report non-JSON successful LLM endpoint responses as `LLMError` instead of leaking `JSONDecodeError`.
- Report null or otherwise non-string LLM message content as `LLMError` instead of leaking `TypeError`.
- Reject non-mapping `window` and `correlation` profile sections as configuration errors instead of crashing.
- Propagate the documented MMT plugin protocol (OCPP_EXAMPLE, id 993) into normalised session and event reports so protocol-scoped network flows stay in scope.
- Include the effective window, correlation, signal and scope configuration in the benchmark run fingerprint so differing boundaries no longer overwrite one report directory; the default configuration keeps the documented run id.

### Security

- Raised the development dependency pytest from 8.4.2 to 9.0.3 to fix PYSEC-2026-1845 (GHSA-6w46-j5rx-g56g).
