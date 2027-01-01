# Releasing the RNP WKD service

This document defines the service versioning, release artifacts, verification
steps, migration policy and deployment/rollback cadence for the WKD service.

## Versioning

The WKD service is a service, not a client library. Releases use Semantic
Versioning (`MAJOR.MINOR.PATCH`):

- **MAJOR** — a breaking API, storage-schema or protocol change that requires
  coordinated client changes or a destructive migration.
- **MINOR** — backwards-compatible API endpoints, portal features, protocol
  additions (for example HKP/HKS or VKSM endpoints) or new configuration
  variables that keep existing deployments working.
- **PATCH** — backwards-compatible fixes, security hardening, dependency
  updates and documentation corrections.

`package.json`'s `version` is the source of truth. Release tags are immutable
`vMAJOR.MINOR.PATCH` tags (for example `v0.1.0`). A tag is valid only when its
numeric part matches `package.json`; the release workflow enforces this before
building or publishing anything.

Changes are recorded under `## [Unreleased]` in
[CHANGELOG.md](../CHANGELOG.md) as they merge. A release moves those entries
under a new `## [X.Y.Z]` heading matching the tag version in the
release-preparation commit, updates `package.json`, and creates the tag. The
release workflow extracts that changelog section into the GitHub Release notes
and fails if the section is missing, so migration notes for the release are
always published with the artifacts.

## Cutting a release

1. Ensure `main` is green (`npm run typecheck`, `npm test`, `npm run build`).
2. Update `CHANGELOG.md` with a `## [X.Y.Z]` section and set the same version
   in `package.json`; include migration notes for any schema or configuration
   change.
3. Merge the release-preparation pull request to `main`.
4. Tag the merge commit and push the tag:

   ```sh
   git tag -s vX.Y.Z -m "RNP WKD service vX.Y.Z"
   git push origin vX.Y.Z
   ```

   Pushing the tag runs the `Release` workflow
   (`.github/workflows/release.yml`). The workflow validates the tag, runs the
   full typecheck/test/Wrangler dry-run build, and publishes a GitHub Release
   with immutable artifacts.

## Release artifacts

Every tagged release attaches:

| Artifact | Contents |
| --- | --- |
| `rnp-WKD service-vX.Y.Z-source.tar.gz` | `git archive` of the tagged commit. |
| `rnp-WKD service-vX.Y.Z-worker.tar.gz` | Wrangler dry-run Worker bundle (`dist/`). |
| `rnp-WKD service-vX.Y.Z-sbom.cdx.json` | CycloneDX SBOM generated with `npm sbom`. |
| `rnp-WKD service-vX.Y.Z-SHA256SUMS` | SHA-256 checksums for the three archives above. |

The two archives and the SBOM are covered by a GitHub build-provenance
attestation (SLSA provenance) created with
`actions/attest-build-provenance`. Verify a downloaded release before
deploying it:

```sh
sha256sum -c rnp-WKD service-vX.Y.Z-SHA256SUMS
gh attestation verify rnp-WKD service-vX.Y.Z-worker.tar.gz --repo rnpgp/WKD service
gh attestation verify rnp-WKD service-vX.Y.Z-sbom.cdx.json --repo rnpgp/WKD service
```

The checksum file binds the artifacts together; the attestation binds them to
the tagged commit and the release workflow run.

## Migrations and release notes

D1 migrations live in `migrations/` and are applied in filename order by the
deployment workflow. Migration notes for a release must be listed in its
changelog entry; the release workflow copies the matching changelog section
into the GitHub Release notes. Migrations must be forward-only and backwards-compatible
for at least one previous minor release whenever feasible, so a rollback of
the Worker does not leave the database unreadable. For destructive changes,
document the backup/restore step and the minimum Worker version before the
migration is applied.

## Deployment, promotion and rollback cadence

- **Staging** tracks `main` and is deployed automatically when the deployment
  workflow is enabled. Every release candidate is exercised on staging before
  promotion.
- **Production** deploys a released tag, or a Worker version built from that
  tag. Do not deploy an unreleased branch to production. When dispatching a
  manual production deployment, select the release tag as the workflow ref and
  record the resulting Cloudflare Worker version in the deployment summary.
- **Hotfixes** branch from the affected release tag, get a PATCH version bump
  and a new tag, and follow the same verification and artifact path; never
  move or delete a published tag.
- **Rollback** first uses the documented rollback command for the Worker
  (`wrangler rollback --yes --message ...`) or redeploys the previous release
  artifact/tag. Restore D1 with Time Travel only when a migration requires it
  and after taking the documented backup; record the rollback and the
  restored version in the incident notes.

The deployment mechanics (GitHub Environments, secrets, D1 Time Travel
bookmarks and smoke checks) are described in [deploy.md](deploy.md).
