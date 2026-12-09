# Vendored secAnoD services

The four secAnoD application services are vendored here from their upstream
repositories so the integration pipeline builds every secAnoD image from this
repository.

| Service | Upstream repository | Vendored commit | Image name |
|---|---|---|---|
| `api-gateway` | `montimage-projects/secanod-api-gateway` | `7336104489b01063a6bf66f6697d9eadb639416b` | `secanod-api-gateway` |
| `event-store` | `montimage-projects/secanod-event-store` | `7c6d6628f0b5a482cacbdbf2b0e6e522de2464ca` | `secanod-event-store` |
| `llm-engine` | `montimage-projects/secanod-llm-engine` | `8767eeee4c8b76946029663ae1d49d3b073e3a4a` | `secanod-llm-engine` |
| `xai` | `montimage-projects/secanod-xai` | `0878fcf85ed390b0551bc0706defbd86911bfbb7` | `secanod-xai` |

Each tree is a copy of the upstream commit without `.git`, `.github/` or
GitHub-only CI configuration, and without these upstream planning/design notes:
`architecture.md`, `integration-plan.md`, `prd.md`, `tasks.md`,
`verification-plan.md`, `docs/decisions.md`, `docs/poc-report.md` and
`docs/a4-replay-measurement.md`. Licenses, READMEs, Dockerfiles, sources,
tests, fixtures and lockfiles are kept. Retained fixtures are synthetic or come
from the public datasets documented in the service READMEs and fixture
manifests.

The import also applies the deterministic screening edits encoded in
`scripts/vendor-service.sh`: consortium-internal status, design, source and
repository-governance sections are removed from service READMEs; internal
endpoint examples are replaced with local placeholders; README references to
removed planning documents or private deployment charts are removed; and
non-public identifiers are stripped from model documentation. These edits affect
only README/documentation/Helm NOTES text, not source, test or fixture logic. The
only build change after import is in `event-store/Dockerfile`: its pinned `uv`
binary is copied from the upstream multi-arch `uv` container image instead of
being installed with `pip`, so the image builds consistently across
architectures.

Refresh one service after reviewing the new upstream commit and repeating the
same screening:

```bash
scripts/vendor-service.sh <service> <full-upstream-commit-sha>
```

For example:

```bash
scripts/vendor-service.sh api-gateway 7336104489b01063a6bf66f6697d9eadb639416b
```

The script fetches only that commit, expands it with `git archive`, removes the
same upstream-only files, applies the deterministic screening edits above and
replaces `services/<service>/`. It stops if a new upstream commit changes text
it expects to screen; review and adjust the screening rules before continuing.
Secret and data review remain part of the refresh process.
