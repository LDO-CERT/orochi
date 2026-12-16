# Release Guide

Orochi releases are created from a `release/*` branch with the **release** GitHub Actions workflow. The workflow runs the test suite and reusable release gates, builds multi-platform candidate images, scans both `linux/amd64` and `linux/arm64`, signs and attests each candidate digest, and only then promotes those exact digests to the version, commit, and `latest` image tags. The Git tag and GitHub Release are created after image promotion succeeds.

## Before a release

1. Merge the release workflow and its required checks into the default branch. `workflow_dispatch` is only available after the workflow exists on the default branch.
2. Keep branch protections requiring `tests / test`, `release-gates / build-candidate`, `offline-start`, `fresh-install`, and `upgrade-smoke` on `master` and `release/*`.
3. The active `Gate immutable version tags on release checks` ruleset requires these checks from GitHub Actions: `tests / test`, `release-gates / build-candidate`, `release-gates / offline-start`, `release-gates / fresh-install`, `release-gates / upgrade-smoke`, `release-preflight`, `build-and-scan-django`, `build-and-scan-worker`, `build-and-scan-nginx`, `promote-django`, `promote-worker`, and `promote-nginx`. It also restricts tag updates and deletions, with no bypass actors. Do not enable the separate creation restriction: required checks block premature tag creation, while the green release workflow's `GITHUB_TOKEN` can create the final tag after all checks pass.
4. Ensure the release PR has issue links and evidence for the relevant acceptance criteria in its pull request description.

## Publish a release

1. Open **Actions → release → Run workflow** and select the `release/*` branch to release.
2. Enter a new semantic version tag, using the repository's existing `v2.4.0` or `v.2.8.1` style. The workflow accepts either format and rejects an existing tag.
3. Optionally enter a previous release tag for the upgrade smoke test. If omitted, the workflow selects the latest previously published `v*` image.
4. Wait for the tests, all release gates, all three image builds, and scans of both architectures to pass. Do not create the tag or GitHub Release manually.

If a gate or scan fails, no version, commit, or `latest` image tags are promoted and no GitHub Release is created. Candidate images may remain in GHCR under their run-specific `candidate-*` tags for troubleshooting.
