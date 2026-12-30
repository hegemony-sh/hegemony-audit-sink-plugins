<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Contributing

This repository holds the audit sink SDK and plugin wheels of
[Hegemony](https://github.com/hegemony-sh/hegemony). The
[README](README.md) says what is in it and how an audit sink plugin works.
Keep contributions small, tested, and tied to a concrete issue.

## Code of Conduct and security

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Report vulnerabilities privately through the process in
[SECURITY.md](SECURITY.md). Do **not** open public issues for vulnerabilities,
leaked secrets, exploit details, or suspected compromise.

## Licensing and DCO

The [Code of Conduct](CODE_OF_CONDUCT.md) is adapted third-party documentation
under CC-BY-4.0; preserve its attribution and license when editing it. The
source-code licensing and contribution rules below continue to apply to code.

This repository is part of the Hegemony project. Its source is licensed under
`AGPL-3.0-or-later`. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md).
Your contribution is licensed under the same terms, and
contributing it transfers no copyright to the project. There is no Contributor
License Agreement.

The project's own files name Rexonix s.r.o. as the copyright holder, and those
with an SPDX header also name Jakub Trávník as the author (see
[LICENSING.md](LICENSING.md)). If you do not write on behalf of Rexonix s.r.o.,
you keep the copyright in your contribution and may add your own
`SPDX-FileCopyrightText` line to the header of a file you change, as REUSE
recommends.

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO),
version 1.1. A `Signed-off-by:` line certifies that you wrote the change, or
otherwise have the right to submit it under the project licence. Sign off with
`git commit -s`. The DCO GitHub App checks every commit in a pull request: the
sign-off's name and email must match the commit's author. Merge
commits and commits by GitHub bot accounts are skipped. To add a missing
sign-off to every commit on your branch, run
`git rebase --signoff origin/main` and force-push the branch.

A commit written by an AI coding agent is signed off by the person who directs
the agent and submits the work, as its author; the agent is credited in a
`Co-authored-by:` trailer and never signs off in its own name. See the
platform's
[CONTRIBUTING.md](https://github.com/hegemony-sh/hegemony/blob/main/CONTRIBUTING.md#licensing-and-dco).

Licensing questions: [contact@hegemony.sh](mailto:contact@hegemony.sh).

## Setting up and checking a change

Install the workspace and the git hooks with [uv](https://docs.astral.sh/uv/):

```bash
uv sync --all-packages
uv run pre-commit install --install-hooks
```

Before you open a pull request, run what CI runs. `task ci` runs the same list
when [Task](https://taskfile.dev/) is installed:

```bash
uv run ruff check packages plugins tests scripts
uv run ruff format --check packages plugins tests scripts
uv run reuse lint
uv run ty check
uv run pytest
uv run python scripts/build_wheels.py
uv run python scripts/smoke_install_wheels.py
```

`uv run pre-commit run --all-files` runs every hook, which adds the typo check,
the workflow scan (zizmor), the secret scan (gitleaks) and commitlint. CI runs
the last three on every pull request as well.

Every first-party code file carries an SPDX header: a copyright line and the
licence identifier `AGPL-3.0-or-later`. `reuse lint` fails without one. Copy the header
of a neighbouring file. A file that cannot hold a comment is annotated in
`REUSE.toml`.

A first-party file with an SPDX header names Rexonix s.r.o. as the copyright
holder and Jakub Trávník as the author, in the file's own comment syntax:

<!-- REUSE-IgnoreStart -->

```python
# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later
```

<!-- REUSE-IgnoreEnd -->

## Pull requests and commit messages

Open pull requests against `main`. Commit messages follow
[Conventional Commits](https://www.conventionalcommits.org/), and commitlint
(`commitlint.config.mjs`) checks every commit of a pull request. The scope is
optional: lower-case letters, digits and single dashes, at most 20 characters,
for example `fix(core): ...` or `docs: ...`.

Commits decide releases: at the next release, a `fix`, `perf` or `feat`
commit, or a revert, publishes a new version of each package whose directory
it touches, and the other types publish nothing. So choose the type for what
the change does to the published wheels; the table under
[Releasing](#releasing) lists the rules. A revert counts only when its message
carries the `This reverts commit <sha>.` line that `git revert` writes; a bare
`revert:` header releases nothing. A change to a plugin's behaviour
is `fix` or `feat`. Documentation, CI and test changes are `docs`, `ci` and
`test`, and release nothing.

Audit sinks send audit entries to syslog servers, HTTP collectors and
OpenTelemetry endpoints. Tests and documentation use example hosts (`example.com`, `example.org`, or a subdomain
of them) and synthetic credentials, never a real address, hostname, token or
collector URL, even one that no longer works.

## Releasing

A maintainer starts a release with `task release:run` (the `Release` workflow
on `main`); merges collect on `main` until then. `task release:scope` shows
beforehand what a release would bump.

The workflow first lists the packages to release (`scripts/release_scope.py`):
those with a releasable commit (see the table below) that touches the
package's directory since the last tag, plus every plugin when the SDK is one
of them, because each plugin pins the SDK's exact version. No plugin depends on
another plugin: a preset names its base sink type, which the platform resolves
when it loads the sinks, so a core sinks release does not release a preset
pack. The paths
decide, not the scope: a commit that changes only files outside the package
directories, such as a `fix(ci)` touching only workflows, releases nothing.
When no package qualifies the run stops there. Otherwise it calls the shared
[`plugin-release.yml`](https://github.com/hegemony-sh/hegemony-github-workflows)
workflow, which runs [semantic-release](https://semantic-release.gitbook.io/):
it reads the Conventional Commits since the last tag, derives the next
version from them, sets it on the packages to release and moves every plugin's
SDK pin to the SDK's version (`scripts/set_version.py --since`), refreshes
`uv.lock`, prepends each released package's own `CHANGELOG.md`
(`scripts/package_changelog.py`) and the repository's, builds a wheel and an
sdist of every package and smoke-installs the wheels together, keeps only the
released packages' wheels and sdists (`scripts/prune_dist.py`), commits
`chore(release): X.Y.Z [skip ci]`, tags `vX.Y.Z` and publishes those files and
`SHA256SUMS` as the GitHub Release. The release notes end with a table of
every package and its version at the tag, marking the ones the release
publishes (`scripts/release_scope.py --notes`): the tag names a snapshot of the
repository, and each package's version is the tag that last published it. A
package left out keeps its version, so versions can skip numbers (a plugin can
go from 0.3.5 to 0.5.0); the tag names the release, which the Hegemony
platform pins. Once the Release is published, the `pypi` job of `release.yml`
uploads the same wheels and sdists to PyPI with trusted publishing and PEP 740
attestations; it runs in the `pypi` environment, so a required reviewer
approves it. Do not bump versions or push `v*` tags by hand.

| Commits since the last tag (touching a package) | Release |
|---|---|
| `fix`, `perf`, a revert with its `This reverts commit <sha>.` line | patch |
| `feat` | minor |
| breaking change (any type with `!`, such as `feat!:` or `refactor!:`, or a `BREAKING CHANGE:` footer) | **minor, while the major is 0** |
| `chore`, `docs`, `ci`, `test`, `refactor`, `build`, `style` | none |

The 0.x rule is the `"breaking": true` entry in `.releaserc.json`'s
`releaseRules`; once the packages reach 1.0, change its `release` to
`major`. Deleting it is not enough: the analyzer applies every matching
rule and keeps the largest, so a breaking `feat` would still release a minor
through the `feat` rule. The list has no `"release": false` rules, because a
matching one overrides all the others: a breaking `refactor!:` would release
nothing.

Releases are immutable. The pipeline refuses to run when a GitHub Release for
the next tag already exists and never replaces published assets: fix forward
with a new commit, which becomes the next release. The shared workflow creates
a build-provenance attestation for the wheels, sdists and `SHA256SUMS` only
while the repository is public, because GitHub attestations need a public
repository (or an Enterprise plan), so a release cut while the repository was
private ships checksums only.

If the `pypi` job fails after the GitHub Release is published, re-run that
job: it uploads with `skip-existing`, so files already on PyPI are left as
they are. It downloads the files from the published GitHub Release and checks
them against `SHA256SUMS` and their attestations, so a re-run works for as
long as GitHub re-runs the run (30 days); after that, upload by hand as
described below. PyPI never accepts a file name twice, even after a delete.

One failure a re-run cannot repair: semantic-release pushes the release
commit and the `vX.Y.Z` tag before it publishes the GitHub Release, so if
publication fails after that push the tag exists without a Release, and the
next run reads the tag as the last release. Publish that tag's assets by hand
from a checkout of the tag, as the shared workflow's
[README](https://github.com/hegemony-sh/hegemony-github-workflows#recovering-a-tag-without-a-release)
describes (`gh release create vX.Y.Z --verify-tag ... dist/*.whl
dist/*.tar.gz dist/SHA256SUMS` after rebuilding the wheels and sdists at that
tag and keeping only that release's packages with
`uv run python scripts/prune_dist.py X.Y.Z`, with `SHA256SUMS` covering
`*.whl *.tar.gz`). The `pypi` job does not
run for such a tag.

When the `pypi` job cannot do the upload, a maintainer uploads that Release's
files to PyPI by hand. This covers a tag recovered by hand (the job does not
run for it), a Release cut while the repository was private (it has no
attestations, and the job refuses files without one), and a failed `pypi` job
whose run is older than 30 days (GitHub no longer re-runs it):

```bash
(
  set -euo pipefail
  mkdir pypi-upload
  cd pypi-upload
  gh release download vX.Y.Z --repo hegemony-sh/hegemony-audit-sink-plugins \
    --pattern '*.whl' --pattern '*.tar.gz' --pattern SHA256SUMS
  sha256sum --check --strict SHA256SUMS
  shopt -s nullglob
  files=(*.whl *.tar.gz)
  for file in "${files[@]}"; do
    awk -v f="$file" '$2 == f {found = 1} END {exit !found}' SHA256SUMS || { echo "${file} is not in SHA256SUMS" >&2; exit 1; }
  done
  TWINE_USERNAME=__token__ uvx twine upload --skip-existing "${files[@]}"
)
```

The subshell stops at the first failed step, so nothing is uploaded unless
every file downloaded, matched `SHA256SUMS` and is listed there.

Check the files with `gh attestation verify` first when the Release has
attestations. A PyPI token scoped to one project can upload only that
project, and the command above uploads every project in the Release. So
either create a short-lived account-wide token, paste it when twine asks for
the password and delete it right after, or keep project tokens and run the
upload once per project with only that project's files. A hand upload
carries no PEP 740 attestations.

After the upload, the release workflow's `pypi-verify` job checks what PyPI
serves, with `pypi-verify.yml` from hegemony-github-workflows: every wheel and
sdist in the Release's `SHA256SUMS` must be on PyPI under its project and
version with the same sha256, or the job fails. A file without PEP 740
provenance is a warning: the 0.1.0 files were uploaded by hand and have none.
After a hand upload, run the same check from a
checkout of
[hegemony-github-workflows](https://github.com/hegemony-sh/hegemony-github-workflows):

```bash
gh release download vX.Y.Z --repo hegemony-sh/hegemony-audit-sink-plugins \
  --pattern SHA256SUMS --dir /tmp/vX.Y.Z
python3 pypi-check/verify_pypi_release.py /tmp/vX.Y.Z/SHA256SUMS
```

Trusted publishing needs one-off setup outside this repository, done by a
PyPI owner of each project and a repository admin:

- On PyPI, each project (`hegemony-audit-sink-sdk`, `hegemony-audit-sink-core`,
  and every new plugin project before its first release) has a trusted
  publisher for owner `hegemony-sh`, repository
  `hegemony-audit-sink-plugins`, workflow `release.yml` and environment
  `pypi`. A project that does not exist yet needs a pending publisher.
- On GitHub, the `pypi` environment allows deployments from `main` and the
  maintenance branches (`*.*.x`) only and has a required reviewer.

The shared workflow is pinned by commit in `.github/workflows/release.yml`;
a change merged to it reaches this repository through a pull request that
bumps that SHA.

### Maintenance branches

Fixes are released from `main`. A maintenance branch, named `X.Y.x` (`0.2.x`
for the 0.2 releases), is created only when it is needed: a Hegemony
long-term-support line needs a security fix, and it cannot move to the newest
release of this repository. The platform's
[security policy](https://github.com/hegemony-sh/hegemony/blob/main/SECURITY.md#supported-versions)
says which lines are supported.

A maintenance branch takes the security fix, what the fix needs to work, and
repairs that keep the branch buildable. It releases patch versions only:
semantic-release refuses a `feat` or a breaking change there, because the
version would leave the `X.Y` range.

1. Check that `main` has already released a newer minor version. Until it has,
   semantic-release refuses to release from the branch, and the fix belongs on
   `main`.
2. Create the branch from the last tag of that minor version (`v0.2.1` here):

   ```bash
   git fetch origin --tags
   git push origin 'refs/tags/v0.2.1^{commit}:refs/heads/0.2.x'
   ```

3. A repository admin protects the branch with the same rules and required
   checks as `main`, keeps the release GitHub App as a bypass actor, and
   allows the branch in the `pypi` environment. Rules for the pattern `*.*.x`
   cover every later branch too.
4. Open a pull request into the branch with the fix, cherry-picked with
   `git cherry-pick -x`. When the tag is older than this section, first
   cherry-pick the commit that added it: the workflows and `.releaserc.json`
   run as they are on the branch.
5. Start the release on the branch:

   ```bash
   gh workflow run release.yml --ref 0.2.x
   ```

6. Check that the newest release still has GitHub's "Latest" mark, and set it
   back if it moved: `gh release edit <newest tag> --latest`.
7. Move the plugin pin on the platform's `N.x` branch to the new tag.
