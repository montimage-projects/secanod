# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- A4 replay measurement harness and report: exact-fixture relay latency, volume, loss and byte-exactness measurements through the existing Kafka topics, compared only with the documented D1.1 budget.
- XAI report access: consume `secanod.int.xai`, link available reports from alert reads, and serve reports at `GET /v1/xai/{reportId}`.
- Design pack: README, PRD, architecture, phased tasks, integration and verification plans.
- FastAPI gateway scaffold with YAML + `SECANOD_GW_` environment configuration and exported contracts (`docs/config-schema.json`, `docs/openapi-v1.yaml`).
- POC relay: consumes mmt-security STIX 2.1 bundles, applies rule/priority filters and overrides, forwards alerts to `<UC>.SECANOD.alerts`, publishes health envelopes.
- Optional GW-2.1 detection path: `sources.detections.enabled=true` consumes validated O5/O6/O7 detection envelopes, correlates them by entity and time window, and emits deterministic merged STIX bundles while the default flag-off path remains byte-exact.
- Read-only REST API: `GET /v1/alerts`, `/v1/alerts/{id}`, `/v1/stats`, `/v1/health`, `/v1/config`; API-key authentication and operator/admin roles guard write methods.
- Docker Compose end-to-end path with Redpanda and Event Store / secAISOAR contract stubs.
- Unit and STIX contract tests, including tests for previously untested branches.
- POC usage decisions (`docs/decisions.md`) and POC verification report (`docs/poc-report.md`).
- Pre-commit hooks and GitHub Actions CI (lint, contracts, tests, Compose e2e) and static analysis (SAST, dependency audit, shell and workflow lint).
- Verify skill and feature map, `AGENTS.md` agent instructions, IDD configuration.
- Apache-2.0 license, contributing guide, security policy, code of conduct, issue and pull request templates, Dependabot for GitHub Actions.
- Helm chart for the gateway, with lint/template CI checks and a throwaway kind-cluster install test.
- Optional MVP feedback API: false-positive/false-negative submission, Event Store storage, Kafka publication on `secanod.int.feedback`, and Compose end-to-end coverage.
- Per-rule feedback summary endpoint `GET /v1/rules/{ruleId}/feedback`, proxied through the Event Store contract with counts and latest false-positive/false-negative items.

### Changed

- Gateway is configurable and starts simple: the POC relays security alerts only and exposes a read-only API; false-positive / false-negative feedback moves to the MVP and the allowlist to a later stage.
- Container base images are pinned.

### Fixed

- The served application uses the YAML configuration file passed with `--config`.
- STIX bundles whose x-attack-type `extensions` value is not an object are dropped as malformed instead of surfacing as relay errors.
- STIX bundles whose x-attack-type `external_references` value is not a list are dropped as malformed instead of surfacing as relay errors.
- STIX messages with invalid UTF-8 bytes are dropped as malformed instead of surfacing as relay errors.
- Stored-alert reads follow the Event Store camelCase alert contract, so real Event Store records pass through the Gateway without response-model errors.
- Relay memory during alert bursts is bounded by configurable consumer fetch/poll and producer batching/in-flight limits, with batch commits only after relayed sends complete and a synthetic A4 replay load check recording Gateway RSS, loss and duplicates.
