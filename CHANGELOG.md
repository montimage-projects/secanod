# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- All-modules integration harness under `integration/`: one Compose stack for
  the rule-alert path and pytest chain tests across the four components.
- `integration/probe-events/`: real mmt-probe session/event reports are the
  default contract-valid Engine input, isolated per replay; the synthetic
  producer remains available with `PROBE_EVENTS=0`. Guard tests fail the chain
  if the probe crashes or if artifact re-population is unsafe.
- High-volume `probe-events` regression coverage with generated native reports.
- `PROBE_EVENTS_GATE_RETRIES` (default 60) sizes the `probe-events` delivery
  gate, with sizing guidance in `integration/README.md` and an opt-in check
  (`make test-delivery-gate`) for deliveries longer than the default window.
- `mmt-image`: optional `MMT_PROBE_REPO` build argument and automatic build/runtime
  dependencies when `KAFKA_MODULE` is included in `MMT_PROBE_MODULES`.
- `mmt-operator` image: the official mmt-operator v1.7.8 image, pinned by
  digest, configured from environment variables, with a smoke test, CI
  (GitHub Actions and GitLab CI) and a compose example (MongoDB + operator +
  `mmt-image` probe); guide step 8.
- README: component table with codebase links, development status and the version used in each image.
- EU emblem with the funding statement next to the acknowledgment in the README.
- `mmt-image`: mmt-probe + mmt-dpi + mmt-security behind one wrapper, with a
  smoke test on a synthetic `sample.pcap` (`b6179fc`).
- `mmt-plugin-generator` image: mmt-plugin 0.2.0, hash-pinned (`502610f`).
- `rule-generator` image: SecRuleGen 0.2.0 (`secrulegen`), no model or key
  built in (`3129a38`).
- CI on GitHub Actions and GitLab CI: build, smoke test and publish multi-arch
  (amd64 + arm64) images (`b6179fc`, `2290542`, `3531137`, `4d07ffb`).
- Deployment and user guide `docs/guide.md` and component overview
  (`bcd0650`, `0df72ae`, `1c0d83c`).
- `LICENSE` (Apache-2.0), `LICENSING.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue and PR/MR templates, Dependabot
  configuration for GitHub Actions, `.gitignore`.

### Changed

- Integration harness runs the Engine's documented Kafka `consume` service and
  uses API-key-authenticated Gateway feedback requests, matching the current
  component contracts.
- All images pinned to one aligned MMT version set: mmt-dpi v1.11.0
  `d9775bf2`, mmt-security `a78a4fd4` (`02f01e7`, `cbfae04`).
- `mmt-image`: security analysis on by default; the smoke test requires an
  alert (`26794c8`).
- `rule-generator`: mmt-security's name table regenerated from mmt-dpi 1.11.0
  (`2a0e614`).
- GitLab CI builds arm64 via QEMU (`38f2b7d`).
- Docs reorganised for the public repository; project-internal details removed.

### Fixed

- Integration Engine detection fixtures satisfy the documented warm-up/evidence
  contract: a deterministic multi-window synthetic capture and matching
  synthetic reports warm one shared entity before a heartbeat-flood burst,
  while producer-before-engine startup ordering lets auto-created Kafka topics
  serve the suite without topic pre-creation.
- Synthetic Engine input publishing fails instead of writing a completion
  manifest when Kafka messages remain queued after the producer flush timeout.
- `probe-events` applies Kafka backpressure instead of failing on a full local
  queue, streams large replays without loading them into memory, and writes
  completion manifests with per-report-type delivery counts.
- Large replays no longer have to fit a fixed 120 s delivery gate before the
  Engine can start, and a manifest left by an earlier `probe-events` run no
  longer passes the gate early. A failed delivery writes its manifest to
  `probe-events-manifest.json.failed` and never passes the gate.
- Integration artifact population no longer truncates probe-mapped plugins or
  rules when Compose re-runs the one-shot copier: identical files are skipped
  and changed files are installed by same-volume rename.
- Retry GitHub source fetches during image builds (`3e2f324`).
- GitLab CI docker-in-docker on Kubernetes runners: executor configuration,
  daemon-ready wait (build and publish), bridge MTU (`d74ab0a`, `2a01e42`,
  `8dcc294`, `6d8e62c`).

[Unreleased]: https://github.com/montimage-projects/secanod/commits/main
