# Contributing to secAnoD

Thanks for your interest. The public repository is
[montimage-projects/secanod](https://github.com/montimage-projects/secanod) on
GitHub; issues and pull requests are welcome there. The maintainers also develop
on a project GitLab instance and keep the two `main` branches in sync.

## Prerequisites

- Docker with buildx.
- bash.
- python3, only to regenerate `images/mmt-image/tests/sample.pcap`.

## Build and test one image

```bash
docker build -t <image> images/<image>
IMAGE=<image> images/<image>/tests/smoke-test.sh   # must end with "smoke test PASSED"
```

- Building linux/amd64 on Apple Silicon has a known LTO issue: see
  [images/README.md](images/README.md).
- To regenerate the sample capture, see
  [images/mmt-image/README.md](images/mmt-image/README.md#testing).

## Adding a service or changing the MMT versions

- New service: follow [images/README.md](images/README.md#adding-a-new-service).
  Register it in the `image` matrix of `.github/workflows/images.yml` (both the
  `build` and `merge` jobs). The GitLab CI matrix is updated by the maintainers.
- The three MMT images (`mmt-image`, `mmt-plugin-generator`,
  `rule-generator`) share one aligned MMT version set (mmt-dpi, mmt-security,
  mmt-probe). Change the pins in all three images together; see
  [images/mmt-image/README.md](images/mmt-image/README.md#build-arguments).

## Conventions

- Commit messages and PR titles follow
  [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope): summary`).
- Shell scripts start with `#!/usr/bin/env bash` (exceptions:
  `images/mmt-operator/entrypoint.sh` and the CVE scanner wrappers in
  `scripts/` are POSIX `sh` for minimal Alpine CI images) and must
  pass `shellcheck -S warning images/*/entrypoint.sh images/*/tests/smoke-test.sh scripts/*.sh`.
  [hadolint](https://github.com/hadolint/hadolint) is recommended for Dockerfiles
  but not enforced.
- Update the image README (and `docs/guide.md` if usage changes) and add an
  entry under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) in the same PR.

## CI

Two pipelines build every image under `images/*` and run its smoke test:

| | GitHub Actions (`.github/workflows/images.yml`) | GitLab CI (`.gitlab-ci.yml`) |
|---|---|---|
| Runs on | PRs (paths `images/**`, the workflow file); pushes to `main` and `v*` tags; manual `workflow_dispatch` | MRs and branch pushes (paths `images/**`, `.gitlab-ci.yml`); every tag |
| Build + smoke test | amd64 and arm64, natively (`ubuntu-24.04`, `ubuntu-24.04-arm`) | amd64 (docker-in-docker); arm64 only in `publish`, under QEMU, smoke-tested before push |
| Publishes | `main` pushes and `v*` tags, never PRs | default branch (path-filtered) and tags, never MRs |
| Registry | `ghcr.io/montimage-projects/<image>` | the project's GitLab Container Registry (`$CI_REGISTRY_IMAGE/<image>`) |
| Tags | `latest` (default branch only), `<branch>`, `sha-<7-char sha>`, `X.Y.Z` on `vX.Y.Z` tags (`v` stripped) | `latest` (also moved by tag pipelines), `<8-char short sha>`, `vX.Y.Z` (`v` kept) |
| Multi-arch | per-arch push by digest, then `imagetools create` | `buildx --platform linux/amd64,linux/arm64 --push` |

The same release is `:X.Y.Z` on GHCR and `:vX.Y.Z` on GitLab.

`.gitlab-ci.yml` is tuned for the GitLab instance's Kubernetes runners and is
owned by its maintainers; external PRs should not change it.

## Pull requests

- Fill in the PR template.
- CI must pass on amd64 and arm64.
- One topic per PR.

## Licensing of contributions

secAnoD is licensed under Apache-2.0 ([LICENSE](LICENSE)). By contributing, you
agree that your contribution is licensed under the same terms (inbound =
outbound). Per-component details: [LICENSING.md](LICENSING.md).

## Security and conduct

- Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in
  public issues.
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
