## Summary

<!-- What does this MR change, and why? -->

## Affected images

- [ ] mmt-image
- [ ] mmt-plugin-generator
- [ ] rule-generator
- [ ] none (docs / CI only)

## Checklist

- [ ] The MR title follows Conventional Commits (`type(scope): summary`).
- [ ] The smoke test passes locally: `IMAGE=<image> images/<image>/tests/smoke-test.sh`.
- [ ] If the aligned MMT version set changed, it changed in all three images.
- [ ] The image README and/or `docs/guide.md` are updated.
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]`.
- [ ] A new service is added to the image matrices of `.gitlab-ci.yml` and `.github/workflows/images.yml` (both jobs).
