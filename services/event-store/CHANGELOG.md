# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Design pack: README, PRD, architecture, phased tasks, integration and verification plans.
- POC skeleton and v1 contracts: message JSON Schemas, QuestDB DDL (`schemas/tables.sql`), REST contract (`openapi.yaml`).
- Idempotent Kafka ingest worker for `secanod.int.rule-alerts` and, when enabled, `secanod.int.detections`, with a fixture replay CLI and synthetic fixtures.
- FastAPI endpoints: health, alert search/get, detection search, stats, related alerts, feedback submission and per-rule summaries, `GET/PUT /v1/windows/{entity}`, append-only versioned baseline lifecycle `GET/PUT /v1/baselines/{entity}/{signal}` with rare-event carry-forward, and `POST /v1/exports/training` for feedback-labelled Parquet training extracts.
- Docker Compose package (QuestDB, Redpanda, API, ingest worker) and an end-to-end POC test.
- Unit tests for contracts, API and ingest; POC usage decisions (`docs/decisions.md`) and POC verification report (`docs/poc-report.md`).
- Pre-commit hooks and GitHub Actions CI (lint, secret scan, unit and Compose end-to-end tests on Python 3.11 and 3.12) and static analysis (SAST, secrets history, dependency audit, workflow lint).
- Verify skill and feature map, `AGENTS.md` agent instructions, IDD configuration.
- Historic alert import CLI for mmt-operator v1.7.8 security report rows and numeric-keyed `security` JSON exports, including directory/zip/tar campaign archives, deterministic STIX conversion and idempotent QuestDB writes.
- Operator-configured retention per table, UC and data class: exact read-time expiry, periodic conservative QuestDB partition sweeps, documented `dataClass` validation, and export-safe outward reads that never return sensitive or unrecognized data classes.
- Apache-2.0 license, contributing guide, security policy, code of conduct, issue and pull request templates, Dependabot for GitHub Actions.
- Helm chart for QuestDB, Redpanda, API and ingest with ClusterIP-only services and a persistent QuestDB volume.
- QuestDB checkpoint backup/restore scripts, documentation, and a kind-based restore drill covering exact alert restoration and post-backup sentinel-alert removal.

### Changed

- Design proposal: QuestDB as the store, an operator feedback store, and no self-chosen numeric targets.
- QuestDB storage writes hardened.
- The container image runs as a non-root user.

### Fixed

- Kafka alert flood ingest now writes bounded QuestDB ILP batches through HTTP `/write` instead of multi-row SQL `INSERT` transactions, preserving batched deduplication, bounded memory, backoff and offset-commit-after-write behavior.
- Alert flood ingest now uses QuestDB WAL-native `DEDUP UPSERT KEYS(ts, stix_id)` instead of read-before-write lookups, writes independent bounded chunks with at most four concurrent writer threads per synchronous Kafka batch, and keeps offset commit after all chunk writes succeed.
- `/v1/related` now bounds correlation reads with a documented default and maximum `limit` of 100, performs endpoint matching, exclusion, counting and row selection in QuestDB rather than materializing candidates in the API process, and adds additive `total` and `truncated` response fields while `count` remains the returned row count; secanod-xai consumers should use those fields when handling capped correlation results.
- Alert and detection list reads now page keyset batches through QuestDB and stream JSON items incrementally, preserving the existing v1 envelopes while bounding API-process memory when broad history queries return very large result sets.
- `/v1/stats` now computes buckets, groups and counts in QuestDB instead of materializing every matching alert row in the API process, preserving the existing v1 response shape.

- Kafka client replaced by one compatible with Python 3.12.
- Non-object alert extension payloads now raise `ContractError` instead of an attribute error.
- Non-list alert `external_references` payloads now raise `ContractError` instead of `TypeError` or `KeyError`.
- Invalid UTF-8 alert and detection payloads now raise `ContractError` instead of `UnicodeDecodeError`, so ingest drops them and keeps consuming.
- Non-numeric detection confidence values now raise `ContractError` instead of `TypeError` or `ValueError`.
