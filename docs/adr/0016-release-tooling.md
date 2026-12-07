# 16. Release tooling: release-please, GoReleaser and build provenance attestations

- Status: Accepted
- Date: 2026-12-06

## Context

D15 names the release tools: release-please for the version and the changelog, GoReleaser for the artifacts. Until S19a a release was a hand-made tag (v0.1.0, v0.2.0, v0.4.0) and the only install path was `go install`, so the threat model's T7 listed signing and provenance as planned. A release workflow holds a write token, so it gets the care of a T3 path: least privilege per job, every action pinned by SHA, no expression in a shell, and no write token in the job that runs build code.

## Decision

**The flow.**

1. Commits on `main` follow Conventional Commits. `.github/workflows/release-please.yml` runs on every push to `main` and opens or updates one release pull request, which bumps `.release-please-manifest.json` and prepends to `CHANGELOG.md`. The changelog sections are feat, fix, perf, security and docs (`release-please-config.json`); refactor, test, build, ci, chore and style are hidden. Before 1.0.0 a breaking change bumps the minor version (`bump-minor-pre-major`).
   A `Release-As: X.Y.Z` footer in any commit body on `main` sets the next version, and squash merges can carry a contributor's commit bodies, so whoever merges the release pull request checks the version it proposes. `Release-As: X.Y.Z-rc.N` gives a release candidate, which the publish job marks as a pre-release. Any other pre-release form (`-beta.1`, `-alpha`) is not supported: the tag check fails the build while the release is still a draft, and the runbook below applies.
2. The manifest starts at 0.4.0, the latest tag, and `bootstrap-sha` is the commit of v0.4.0 (7405d2f), so the first release pull request lists only what came after it.
3. A maintainer merges the release pull request. On that push release-please tags `vX.Y.Z` and creates the GitHub release as a draft, with the changelog as its notes (`"draft": true`). GitHub creates no tag for a draft until it is published, so `"force-tag-creation": true` makes release-please create the tag at once: the build checks it out, and the next release pull request finds this release as the previous one.
4. The same run calls `.github/workflows/release.yml` with the tag (`release-please.yml:68`). Its build job checks that the tag is `vX.Y.Z` or a release candidate `vX.Y.Z-rc.N` (`scripts/release-tag.sh`, tested by `scripts/release-tag_test.sh` in CI and `just check`) (`release.yml:54`), checks it out with full history, checks that the tag points at `GITHUB_SHA`, the commit the attestation will name as its source, runs GoReleaser 2.20.5 with `--skip=publish` (`release.yml:88`), checks that the linux/amd64 binary prints `cerberus vX.Y.Z` (`release.yml:93`), and attests the archives and `checksums.txt` with `actions/attest-build-provenance` (`release.yml:103`). Its publish job uploads the same files to the draft with `gh release upload` and no `--clobber`, so an asset is never replaced, and its last step publishes the draft with `gh release edit --draft=false`. A release is therefore visible only once every archive and `checksums.txt` is attested and attached, and this order still works if the maintainer turns on immutable releases, which lock a release once it is published.

`release.yml` has no `release` or tag `push` trigger. A release and a tag made with `GITHUB_TOKEN` start no workflow, so such a trigger would never fire on the default setup, and with an App token it would build the same release twice. Calling it from the release-please run works with either token. What to do when a step fails is in "Recovering a failed release" below.

**GoReleaser.** `.goreleaser.yaml` builds `./cmd/cerberus` for linux, darwin and windows on amd64 and arm64 with `CGO_ENABLED=0`, `-trimpath` and `mod_timestamp: {{ .CommitTimestamp }}`, runs `go mod verify` first, and writes `tar.gz` archives (`zip` for windows) holding the binary, LICENSE and README.md, and a SHA-256 `checksums.txt`. Every archive entry gets owner and group `root`, a fixed mode and the commit date as its time (`builds_info` and each file's `info`), so the archive bytes depend on neither the checkout's file times nor the builder's user. Two snapshot builds from two separate fresh clones of the same commit, in different directories and with LICENSE and README.md touched in one of them, gave identical `checksums.txt`. That was measured on one machine with one Go toolchain; a CI build reproduces it only with the same Go version, which `go.mod` fixes. GoReleaser writes no changelog (`changelog.disable`) and keeps the notes release-please wrote (`release.mode: keep-existing`). The Go toolchain is the one `go.mod` names, through `setup-go` with its cache off, so no cached module from another run is restored.

**Windows.** Windows is built, as a `zip`. The Report job reads `pack.json` and `model.json`, which other jobs wrote, through `readHostile`. On Linux and macOS it opens them with `O_NOFOLLOW|O_NONBLOCK` (`internal/app/hostile_unix.go`), and Windows has no `O_NOFOLLOW`. There `readHostile` (`internal/app/hostile_windows.go`) opens with `windows.CreateFile` and `FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS`, so a symlink or junction is opened as itself and not followed, then refuses the handle as not a regular file when `GetFileType` is not `FILE_TYPE_DISK` (a named pipe or a device) or `GetFileInformationByHandle` reports `FILE_ATTRIBUTE_REPARSE_POINT` or `FILE_ATTRIBUTE_DIRECTORY`. The size limit and its error are the same. Opening a named pipe does not wait for a writer, so Windows needs no `O_NONBLOCK`; the other reads of files from outside (`--pack`, the PR text files, a trace) keep their plain open with the regular-file check, which builds on Windows as it is. `TestReadHostile` holds both versions to the same table, and a `windows-2025` job in ci.yml runs it with `TestRequireIsolationFailsClosed`; `just check` and the CI lint job vet the code for windows on amd64 and arm64. The scanner sandbox has no Windows backend: as on any system other than Linux and macOS, every scanner run fails closed with `sandbox.ErrUnsupported`, so a change that needs a scanner errors instead of passing, and `--require-sandbox` fails before anything runs. Run Cerberus in CI on Linux.

**The version.** GoReleaser sets `internal/app.version` with `-X` to `v{{ .Version }}` (`.goreleaser.yaml:30`). `app.Version()` (`internal/app/app.go:30`) returns that; without it, the module version the toolchain stamped (`go install ...@v0.5.0` gives `v0.5.0`, a `go build` in a checkout gives a pseudo-version); without that, `(devel)` with the first 12 characters of `vcs.revision` and `-dirty` for a modified tree; and otherwise `(devel)`. `cerberus version`, `cerberus --version` and `cerberus -version` print it. `go install` behaves as before.

**The GoReleaser download.** `goreleaser/goreleaser-action` v7.3.0 (`src/goreleaser.ts` at the pinned SHA) downloads the GoReleaser archive for the pinned version and checks its SHA-256 against `checksums.txt` from the same GitHub release, failing on a mismatch or a missing entry. That protects the download in transit, not against a tampered release, since both files come from one place. It checks the cosign bundle as well only when `cosign` is on the `PATH`, which it is not on a GitHub-hosted runner, and if `checksums.txt` itself cannot be downloaded it logs a warning and continues unverified. Installing cosign before that step would close both gaps; it is a follow-up.

**Provenance, not keys.** No signing key exists anywhere. `actions/attest-build-provenance` signs a SLSA build provenance statement with a short-lived Sigstore certificate bound to the workflow's OIDC identity and stores it on the repository. That is the one signing mechanism; cosign keyless would sign the same files a second way and is not added.

**Permissions.**

| Workflow, job | contents | pull-requests | id-token | attestations | Why |
|---|---|---|---|---|---|
| release-please.yml, top level | none | none | none | none | `permissions: {}` |
| release-please.yml `release-please` | write | write | none | none | the release branch, `CHANGELOG.md`, the tag and the release; the release pull request and its labels |
| release-please.yml `release` (caller of release.yml) | write | none | write | write | the ceiling for the called jobs below; a called job gets at most what its caller grants |
| release.yml, top level | none | none | none | none | `permissions: {}` |
| release.yml `build` | read | none | write | write | checkout; the OIDC token Sigstore signs with; storing the attestation. Runs GoReleaser, the toolchain and the module graph, and holds no write token |
| release.yml `publish` | write | none | none | none | uploads the files; checks out nothing and runs no repository code |
| ci.yml `goreleaser` | read | none | none | none | `goreleaser check` on every pull request |

Every job runs `step-security/harden-runner` and has a timeout. The publish job, which holds `contents: write`, runs it in block mode with an allowlist: `api.github.com`, `uploads.github.com`, `github.com`, and the artifact store (`results-receiver.actions.githubusercontent.com` and `productionresultssa0` to `19.blob.core.windows.net`, as in review.yml). The other jobs stay in audit mode: the build job reaches the Go proxy, the checksum database, GitHub release downloads, Sigstore and the timestamp authority, and an allowlist for it is a follow-up once a release has run and its egress is recorded. `actions/checkout` keeps `persist-credentials: false`. The tag reaches a shell only through `env`.

**Release pull requests and CI.** A pull request opened with `GITHUB_TOKEN` starts no workflow, so the release pull request gets no CI, Cerberus review included. The default, with no new secret: before merging, a maintainer closes and reopens the release pull request, or pushes an empty commit to its branch (`git commit --allow-empty -s -m "chore: run CI"`), which starts CI as that maintainer. The optional alternative: a GitHub App with Contents and Pull requests write, installed on this repository only, its client ID in the repository variable `RELEASE_APP_CLIENT_ID` and its private key in the secret `RELEASE_APP_PRIVATE_KEY`. The token step runs only when the variable is set (`release-please.yml:48`) and is scoped to this repository and those two permissions; without the variable release-please uses `GITHUB_TOKEN` and nothing fails.

**The action consumers use.** A consumer calls `review.yml@<SHA>` and passes the same SHA as `cerberus-ref`, and each job builds Cerberus from that commit (`review.yml:144`, `:350`, `:431`). That stays: the binary is the exact commit the caller pinned, it needs no release to exist for that commit, and it adds no download and no new host to Reason's egress allowlist. Release binaries are for people and for CI outside the reusable workflow.

**Threats.** T7 (Cerberus's own supply chain) is the one this changes: releases now carry build provenance a user can verify, and the code that builds a release never holds a write token. T2 (exfiltrated secrets): the only new secret is the optional App key, read in one step of a job that runs no repository code, and the App token is scoped to two permissions on one repository. T5 (a pull request disables Cerberus): release-please.yml runs on push to `main` only, so a pull request cannot run it, and release.yml has no trigger but `workflow_call`. The release pull request's missing CI is a gap in T5's coverage until a maintainer starts CI on it, which is why the step above is required before a merge.

## How to verify a binary

```sh
gh release download v0.5.0 --repo MarselOtska/cerberus --pattern 'cerberus_*_linux_amd64.tar.gz' --pattern checksums.txt
sha256sum --check --ignore-missing checksums.txt
gh attestation verify cerberus_0.5.0_linux_amd64.tar.gz --repo MarselOtska/cerberus \
  --signer-workflow MarselOtska/cerberus/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

`--repo` checks that the attestation was made in this repository. `--signer-workflow` checks that release.yml, the workflow that builds, signed it; for a reusable workflow the signer is the called workflow, not release-please.yml. `--source-ref refs/heads/main` checks that the run started from `main`: without it, anyone who can push a branch could add a workflow on that branch that calls its own copy of release.yml and attests any file, and that attestation would pass the first two checks. `--deny-self-hosted-runners` rejects an attestation made on a self-hosted runner; every release job runs on a GitHub-hosted one. `checksums.txt` is attested too, so `gh attestation verify checksums.txt ...` covers every archive it lists.

## Recovering a failed release

Until the publish job's last step the release is a draft, so a failure leaves nothing a user can download. The build artifact is kept for 7 days.

- **The build job fails on a runner or network problem** (a download, the attestation service): "Re-run failed jobs" on the release-please run. The tag has not moved, so the build is the same.
- **The build job fails because of the code** (`go mod verify`, the GoReleaser config, the version check, the tag check): a re-run fails the same way. Delete the draft and the tag, fix the cause on `main`, and release again:
  ```sh
  gh release delete vX.Y.Z --repo MarselOtska/cerberus --cleanup-tag --yes
  ```
  The failed version is not reused: its release pull request is merged and `CHANGELOG.md` already has its entry. In the fix's pull request set `"release-as": "X.Y.Z+1"` (the next patch) in `release-please-config.json`, so the version does not depend on what release-please infers once the draft is gone; the next push to `main` opens that release pull request. Remove `release-as` in the next change after that release is out.
- **The tag check fails** ("vX.Y.Z is ..., but this run is for ..."): release-please created the release on a later push than the merge of its pull request, so the attestation would name the wrong commit. Re-running the release-please run of the merge commit is not possible once the tag exists; delete the draft and the tag and release again as above.
- **The attest step fails** while the repository is private on a free plan: make the repository public (or use Enterprise Cloud), then "Re-run failed jobs".
- **The publish job fails in the upload**, part way: on the draft, delete the assets that did get uploaded (`gh release delete-asset vX.Y.Z <file> --repo MarselOtska/cerberus --yes` for each), then "Re-run failed jobs" within 7 days. After 7 days the artifact is gone: delete the draft and the tag and release again as above, because a rebuild would be attested by a new run.
- **The publish job fails in the last step** (all assets uploaded, still a draft): "Re-run failed jobs" fails at the upload, because the assets exist. Publish by hand after checking the assets against `checksums.txt` and the attestations: `gh release edit vX.Y.Z --draft=false --repo MarselOtska/cerberus`.

Never publish a draft whose assets are missing or do not verify, and never move a tag that a published release points to.

## What the maintainer must do

1. Settings, Actions, General, Workflow permissions: turn on "Allow GitHub Actions to create and approve pull requests", or release-please cannot open its pull request.
2. Artifact attestations need a public repository, or GitHub Enterprise Cloud for a private one. While the repository is private on a free plan the attest step fails and nothing is uploaded; make it public before the first release.
3. Before merging each release pull request, start CI on it (close and reopen, or an empty commit), unless the optional App is set up.
4. Optionally create the GitHub App and set `RELEASE_APP_CLIENT_ID` and `RELEASE_APP_PRIVATE_KEY`.

## Consequences

- A release is a merge of the release pull request; nobody tags by hand.
- `just release-check` runs `goreleaser check` and a snapshot build into `dist/` (git-ignored); CI runs `goreleaser check` on every pull request (`ci.yml:250`).
- The changelog depends on commit subjects, which squash merges take from pull request titles, so a pull request title must be a conventional commit.

## Follow-ups

- **SBOM.** Not added. GoReleaser's `sboms` runs syft, and syft is not yet installed pinned and verified in the release job. The plan: `go install github.com/anchore/syft/cmd/syft@<version>` (checked against the Go checksum database, as the scanners are installed in ci.yml), a `sboms: [{artifacts: archive}]` block, and the SBOM files added to the attest step's `subject-path`.
- **Rulesets and the App.** The optional App token carries `contents: write`. Once `main` gets a branch ruleset, leave the App out of the bypass list, or that token could push to `main` directly instead of only to the release branch.
- **A binary download in review.yml (T3).** Only if building from source becomes too slow. The edit would replace each `go build -trimpath -o "$RUNNER_TEMP/cerberus" ./cmd/cerberus` step (`review.yml:144`, `:350`, `:431`) with `gh release download "$TAG" --repo MarselOtska/cerberus --pattern 'cerberus_*_linux_amd64.tar.gz' --pattern checksums.txt`, `sha256sum --check --ignore-missing checksums.txt` and `gh attestation verify <archive> --repo MarselOtska/cerberus --signer-workflow MarselOtska/cerberus/.github/workflows/release.yml --source-ref refs/heads/main --deny-self-hosted-runners`, with a new `cerberus-version` input that must match the tag on `cerberus-ref`. It would add the attestation API and Sigstore hosts to Reason's block-mode allowlist (ADR 0003) and needs a T3 review.
- **GoReleaser download.** Install a pinned cosign (for example `sigstore/cosign-installer` by SHA) before the GoReleaser step, so goreleaser-action verifies the cosign bundle and a missing `checksums.txt` cannot pass silently.
- **Build job egress.** Block mode with an allowlist, once a real release run has recorded its hosts.
- **`cerberus verify`** (T7's plan) can wrap the three commands above, with the same flags, once the first release exists.
- **The `secrets-outside-env` advice** zizmor gives at the auditor persona for the App key: a `release` environment with a protection rule would gate it, which is a repository setting for the maintainer.

## Alternatives

- **A `release: published` or tag `push` trigger for release.yml.** Never fires with `GITHUB_TOKEN`, and fires a second build with an App token.
- **GoReleaser publishing itself.** One job would then run build code with `contents: write`. Splitting build and publish costs one artifact upload.
- **cosign keyless signatures.** A second mechanism over the same files; attestations already bind each file to the workflow run that built it.
- **A personal access token for release-please.** Tied to one person and wider than an App token scoped to two permissions on one repository.
