## Summary

<!-- What does this PR change, and why? -->

## Affected images

- [ ] mmt-image
- [ ] mmt-plugin-generator
- [ ] rule-generator
- [ ] none (docs / CI only)

## Checklist

- [ ] The PR title follows Conventional Commits (`type(scope): summary`).
- [ ] The smoke test passes locally: `IMAGE=<image> images/<image>/tests/smoke-test.sh`.
- [ ] If the aligned MMT version set changed, it changed in all three images.
- [ ] The image README and/or `docs/guide.md` are updated.
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]`.
- [ ] A new service is added to the `image` matrix of `.github/workflows/images.yml` (both jobs). The GitLab CI matrix is updated by the maintainers.
