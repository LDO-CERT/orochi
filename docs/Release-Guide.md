# Release Guide

Orochi releases are created from a `release/*` branch with the **release** GitHub Actions workflow. The workflow runs the test suite and reusable release gates, builds multi-platform candidate images, scans both `linux/amd64` and `linux/arm64`, signs and attests each candidate digest, and only then promotes those exact digests to the version, commit, and `latest` image tags. The Git tag and GitHub Release are created after image promotion succeeds.

## Before a release

1. Merge the release workflow and its required checks into the default branch. `workflow_dispatch` is only available after the workflow exists on the default branch.
2. Keep branch protections requiring `tests / test`, `release-gates / build-candidate`, `offline-start`, `fresh-install`, and `upgrade-smoke` on `master` and `release/*`.
3. The active `Gate immutable version tags on release checks` ruleset requires these checks from GitHub Actions: `tests / test`, `release-gates / build-candidate`, `release-gates / offline-start`, `release-gates / fresh-install`, and `release-gates / upgrade-smoke`. It also restricts tag updates and deletions, with no bypass actors. Do not add the checks that only the release workflow runs (`release-preflight`, `build-and-scan-*`, `promote-*`): for 2.8.4 GitHub did not count them although they had passed, and refused the tag. The workflow itself still creates the tag only after all of them pass. Do not enable the separate creation restriction: the workflow's `GITHUB_TOKEN` must be able to create the tag.
4. Ensure the release PR has issue links and criterion-by-criterion acceptance evidence in its pull request description. Prefer closing issues directly through the merged PR (using closing keywords such as `Fixes #...` / `Closes #...`); when an issue is closed separately after post-merge or release validation, record a closure comment linking the merged PR and summarizing how each acceptance criterion was verified.

## Publish a release

1. Open **Actions → release → Run workflow** and select the `release/*` branch to release.
2. Enter a new semantic version tag, using the repository's existing `v2.4.0` or `v.2.8.1` style. The workflow accepts either format and rejects an existing tag.
3. Optionally enter a previous release tag for the upgrade smoke test. If omitted, the workflow selects the latest previously published `v*` image. The upgrade from the oldest supported release is always tested too.
4. Wait for the tests, all release gates, all three image builds, and scans of both architectures to pass. Do not create the tag or GitHub Release manually, except as described below.

If a gate or scan fails, no version, commit, or `latest` image tags are promoted and no GitHub Release is created. Candidate images may remain in GHCR under their run-specific `candidate-*` tags for troubleshooting.

If only `create-github-release` fails, the images are already public, as `latest` too. Do not run the workflow again: it would build and promote new images. Find out why it failed, then create the release by hand on the commit the workflow ran on:

```bash
gh release create <version> --repo LDO-CERT/orochi --target <commit> --title <version> --generate-notes
```

## Oldest supported release

Upgrades are supported and tested from **v.2.5.0**, set as `OLDEST_SUPPORTED_TAG` in `.github/workflows/release-gates.yml`. That release used PostgreSQL 16, so the gate also covers moving the database to the current major version with `scripts/postgres/upgrade_postgres.sh`. Upgrades from older releases are not tested. To drop support for a release, raise the tag, and keep one that covers a change of PostgreSQL major version as long as users may still need it.
