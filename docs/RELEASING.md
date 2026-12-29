# Releasing

`.github/workflows/release.yml` builds the release files of a version tag, records where and how each was built
(SLSA build provenance, signed through Sigstore), and attaches them to a **draft** GitHub release. Publishing the draft,
and anything on PyPI or in an image registry, stays with the owner.

**Status.** The workflow has not run: no tag exists. Its structure is tested offline (`scripts/tests/test_release_workflow.py`).
See "Not verified".

## What a tag starts

A push of a tag `vX.Y.Z` runs two jobs.

**Build and attest** (`contents: read`, `id-token: write`, `attestations: write`):

1. `scripts/release_check.py vX.Y.Z` refuses the tag unless every `packages/*/pyproject.toml` says `X.Y.Z` and
   `CHANGELOG.md` has a `## [X.Y.Z]` section. A tag pushed before the release commit builds nothing.
2. The quick phases of the release gate (`validate_release.py --skip-pytest`). The full test suite already ran in CI on
   that commit.
3. The files, in one flat directory:

   | File | From |
   |---|---|
   | `strands_agentcore_shield-X.Y.Z-py3-none-any.whl`, `strands_agentcore_shield-X.Y.Z.tar.gz` | `uv build --package strands-agentcore-shield` |
   | `<function>.zip`, `lambdas-manifest.json`, `lambdas-pins.json` | `scripts/build_lambdas.py` (byte-for-byte reproducible), then `--verify` |
   | `gateway-canary.zip`, `canary-manifest.json` | `scripts/build_canary.py` |
   | `agentcore-shield.cdx.json` | CycloneDX SBOM of the repository and its lock files (Syft) |
   | `SHA256SUMS` | sha256 of every file above |
   | `agentcore-shield.provenance.sigstore.json` | The Sigstore bundle of the provenance attestation |

4. `actions/attest-build-provenance` attests every file listed in `SHA256SUMS`. The attestation is signed with a
   short-lived certificate issued to this workflow's OIDC identity; there is no signing key to store or leak. GitHub
   keeps the attestation, and the bundle travels with the files.

**Draft release** (`contents: write`, the only job that can write): creates the draft for the tag with all the files.

A manual run (`workflow_dispatch`) is a dry run: it builds and keeps the files as a workflow artifact for 30 days,
without the tag check, an attestation or a release.

## Verify a file

```bash
gh release download vX.Y.Z --repo vfcarida/AgentCore-Shield --dir release
cd release
sha256sum -c SHA256SUMS
gh attestation verify strands_agentcore_shield-X.Y.Z-py3-none-any.whl --repo vfcarida/AgentCore-Shield
```

`gh attestation verify` checks the signature and that the file was built by a workflow of this repository. Add
`--signer-workflow vfcarida/AgentCore-Shield/.github/workflows/release.yml` to require this workflow, and
`--bundle agentcore-shield.provenance.sigstore.json` to verify offline from the bundle instead of the GitHub API.

## Cutting a release

The steps before the tag are in [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md#releasing): choose the version,
check the commit, write the version into `CHANGELOG.md` and the `pyproject.toml` files in one release commit, then
`git tag -a vX.Y.Z` and push the tag. Review the draft and publish it.

## Not covered

- **PyPI.** The workflow uploads nothing to a package index. Publishing needs the owner's decision on the name and a
  trusted publisher on PyPI; the wheel in the draft is the file to publish, and its attestation can be checked first.
- **Container images.** The five agent images are not built here: they are built for `linux/arm64` and pushed to the
  owner's ECR at deploy time. Signing them (for example with `cosign` and an attestation of the image digest) needs the
  registry to be chosen first.
- **The frontend static export** is published by `docs.yml` to GitHub Pages, not attached to a release.

## Not verified

- The workflow has not run: no tag exists, so no attestation or draft release has been made.
- `gh attestation verify` has not been run against a file from this repository.
- The OpenSSF Scorecard "Signed-Releases" check looks at release files; whether it counts the Sigstore bundle above is
  not known until a release is published.
