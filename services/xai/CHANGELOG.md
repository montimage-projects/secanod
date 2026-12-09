# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Design pack: README, PRD, architecture, phased tasks, integration and verification plans.
- POC project scaffold with JSON Schema contracts (`schemas/`), YAML + `XAI_` environment configuration, Dockerfile and CI.
- POC explanation pipeline: STIX 2.1 rule-alert and O5 detection intake, evidence building, temporal root cause, configurable five-element explanation (template mode, LLM mode with template fallback), JSON and HTML reports, in-memory bus and Kafka adapters (`secanod-xai explain | demo | serve`).
- Operator rating workflow: validate a generated report, collect `sufficient` / `not-sufficient` ratings with optional free-text feedback in a local JSONL store, and export them as CSV or JSON (`secanod-xai rate`, `secanod-xai export-ratings`).
- Optional Event Store history reader for XA-2.1: correlate reports with stored related alerts and detection/alert history through the documented `/v1/related`, `/v1/alerts`, `/v1/alerts/{id}`, and `/v1/detections` APIs while preserving memory-only L0 behavior when unconfigured.
- Synthetic D1-inspired fixtures, unit and L0 end-to-end tests, POC verification report and usage documentation.
- Static analysis in CI: Semgrep, full-history gitleaks, OSV-Scanner.
- Verify skill and feature map, `AGENTS.md` agent instructions, IDD configuration.
- Optional external-LLM payload anonymisation behind `XAI_LLM_ANONYMIZE_EXTERNAL`, off by default and required together with `XAI_ALLOW_EXTERNAL_LLM` for non-loopback/private endpoints.
- Playbook mapper for XA-2.3: metadata-only secAISOAR/AI4SOAR catalogue lookup by MITRE technique, deterministic `playbookRef`/`reasonIfNone` values in reports, absence logging, and LLM validation that prevents invented playbook references.
- Apache-2.0 license, contributing guide, security policy, code of conduct, issue and pull request templates, Dependabot for GitHub Actions.

### Changed

- Design docs: partner roles clarified, feedback-based ratings, self-chosen targets dropped.

### Fixed

- LLM endpoint validation: accept exact hostnames, IP addresses, or CIDR ranges from the documented empty-by-default on-prem allowlist, including RFC 6598 `100.64.0.0/10` overlay endpoints, without enabling external-LLM traffic.
- Element policy: validate combined rule-type and priority overlays together so no alert policy enables fewer than three explanation elements.
- Configuration loading preserves an explicitly empty environment mapping instead of falling back to the process environment.
- Explicit `--config` paths that do not exist now fail with an error instead of silently falling back to defaults.
- Demo output: print report paths before the root-cause and lookup-status parenthesis so each D1 demo line ends with the documented `visible-by-alert-id)` marker.
- LLM fallback: reject wrong-type `nextStep` reference fields before report validation so malformed LLM output uses the template report.
- LLM output validation rejects a non-object `rootCause`, so malformed LLM answers use the template fallback instead of raising `AttributeError`.
- Kafka publishing: omit the flush timeout when none is configured so the producer's own default applies instead of passing an explicit `None`.
- Correlated report context is bounded by `XAI_RELATED_ALERT_LIMIT` (default 50): the newest related alerts are embedded while a schema-valid correlation-summary evidence item reports total, embedded and omitted counts.
- O3 report publication checks the configured byte budget before produce and retries a Kafka `MSG_SIZE_TOO_LARGE` failure with a schema-valid degraded report; other per-alert publication failures are surfaced, counted and logged instead of disappearing silently.
- Kafka serving no longer runs report generation synchronously inside the consumer poll loop: a bounded worker handoff with pause/resume backpressure keeps polling alive during slow enrichment or LLM work, and offsets are manually committed only after handling.
- Kafka serving now uses configurable parallel report workers (`kafka.report_workers`, default 4), independently caps concurrent LLM requests (`llm.max_concurrent_requests`, default 1), caches bounded Event Store entity-search supersets without changing exact report selection, and commits input offsets only for contiguous positions whose reports were published.
