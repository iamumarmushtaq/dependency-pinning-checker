# dependency-pinning-checker

[![CI](https://github.com/iamumarmushtaq/dependency-pinning-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/dependency-pinning-checker/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/dependency-pinning-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/dependency-pinning-checker) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Find unpinned dependencies, floating Docker tags and mutable GitHub Actions refs across a whole project.**

Walks a project folder and reads every manifest it knows: pip requirements, `pyproject.toml`, `Pipfile`, `package.json`, Dockerfiles, Compose files, `go.mod`, `Gemfile` and GitHub Actions workflows. Anything that can silently change between two builds is reported with its file and line, how risky it is, and what a pinned version looks like. Severity drops when a lock file next to the manifest already pins the resolved versions, so you are not nagged about ranges that are actually locked.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 dependency_pinning_checker.py examples/sample-project --workflows examples/sample-project/ci-workflows
```

More ways to use it:

```bash
python3 dependency_pinning_checker.py                                # current folder, .github/workflows included
python3 dependency_pinning_checker.py path/to/project --json         # machine-readable report
python3 dependency_pinning_checker.py . --min-severity medium        # hide low and info
python3 dependency_pinning_checker.py services/api/requirements.txt  # a single manifest
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/dependency-pinning-checker` and run `dependency-pinning-checker`.

## Sample output

```console
$ python3 dependency_pinning_checker.py examples/sample-project --workflows examples/sample-project/ci-workflows
examples/sample-project: scanned 10 files, 32 findings (17 high, 9 medium, 3 low, 3 info)

Dockerfile
  L1    medium FROM python:3.12-slim                           tag without a digest; tags can be re-pushed
                                                               fix: pin it: python:3.12-slim@sha256:<digest>
  L9    high   FROM node                                       no tag, so it means :latest
                                                               fix: pin it: node:<version>@sha256:<digest>

Gemfile
  L3    medium gem 'rails', '~> 7.1'                           version range and no Gemfile.lock
                                                               fix: commit Gemfile.lock and install with bundle install --deployment
  L4    high   gem 'pg'                                        no version
                                                               fix: add a version: gem 'pg', '~> x.y'
  L6    high   gem 'internal_billing'                          git gem tracks branch 'main'
                                                               fix: add ref: '<40-character commit SHA>'

ci-workflows/ci.yml
  L10   medium uses: actions/setup-python@v5                   tag 'v5' can be moved to other code
                                                               fix: pin actions/setup-python@<commit SHA> # v5 (Dependabot keeps it updated)
  L14   medium uses: docker://alpine:3.20                      tag without a digest; tags can be re-pushed
                                                               fix: pin it: alpine:3.20@sha256:<digest>

ci-workflows/release.yml
  L9    high   uses: example-org/shared-workflows/.github/...  'main' looks like a branch; every run gets the latest commit
                                                               fix: pin example-org/shared-workflows/.github/workflows/build.yml@<40-character commit SHA>
  L16   medium uses: softprops/action-gh-release@v2            tag 'v2' can be moved to other code
                                                               fix: pin softprops/action-gh-release@<commit SHA> # v2 (Dependabot keeps it updated)

docker-compose.yml
  L7    medium image: postgres:16                              tag without a digest; tags can be re-pushed
                                                               fix: pin it: postgres:16@sha256:<digest>
  L9    high   image: redis:latest                             ':latest' changes all the time
                                                               fix: pin a version tag plus @sha256:<digest>

go.mod
  L10   info   replace example.com/internal/auth => ../auth    replaced with a local path; other machines cannot build it the same way
                                                               fix: remove it before release or point it at a tagged module

pyproject.toml
  L10   low    httpx>=0.27                                     version range, not a pin
                                                               fix: fine for a library; for an app commit a lock file (uv lock, pdm lock, poetry lock)
  L11   medium pydantic                                        no version at all; installs whatever is newest
                                                               fix: fine for a library; for an app commit a lock file (uv lock, pdm lock, poetry lock)
  L16   low    boto3>=1.34,<2                                  version range, not a pin
                                                               fix: fine for a library; for an app commit a lock file (uv lock, pdm lock, poetry lock)

requirements.txt
  file  low    -                                               pins have no --hash, so a swapped file on the index is not caught
                                                               fix: pip-compile --generate-hashes, then pip install --require-hashes
  L3    medium --extra-index-url https://pypi.internal.exa...  extra index: a public package with the same name can win (dependency confusion)
                                                               fix: use one --index-url that proxies both, or pin with --hash
  L7    high   requests>=2.28                                  version range, not a pin
                                                               fix: pin it: requests==<version> (pip-compile or pip freeze)
  L8    high   celery~=5.3                                     version range, not a pin
                                                               fix: pin it: celery==<version> (pip-compile or pip freeze)
  L9    high   pyyaml                                          no version at all; installs whatever is newest
                                                               fix: pin it: pyyaml==<version>
  L10   high   numpy==1.*                                      wildcard version matches many releases
                                                               fix: pin an exact version: numpy==<version>
  L12   high   -e git+https://github.com/example/internal-...  editable VCS install with ref 'main'; it moves
                                                               fix: pin the full 40-character commit SHA after @
  L14   high   reportlab @ https://files.example.com/wheel...  direct URL download without a hash
                                                               fix: add #sha256=<hash> or --hash, or publish it to an index
  L15   info   -e .                                            editable local path, not from an index
                                                               fix: fine for local development; build a wheel for deployments

web/package.json
  file  medium -                                               no lock file next to package.json, so every install can resolve differently
                                                               fix: commit package-lock.json (or yarn.lock / pnpm-lock.yaml) and use npm ci
  L6    high   "express": "^4.19.2"                            range '^4.19.2' floats to new releases
                                                               fix: pin the exact version (npm config set save-exact true)
  L8    high   "chalk": "~5.3.0"                               range '~5.3.0' floats to new releases
                                                               fix: pin the exact version (npm config set save-exact true)
  L9    high   "left-pad": "*"                                 '*' accepts any version
                                                               fix: pin an exact version, e.g. "1.2.3"
  L10   high   "react": "latest"                               'latest' accepts any version
                                                               fix: pin an exact version, e.g. "1.2.3"
  L11   high   "my-fork": "github:example/my-fork#main"        git dependency on #main
                                                               fix: use #<40-character commit SHA>
  L12   info   "ui-kit": "file:../ui-kit"                      local reference, skipped
                                                               fix: fine inside a monorepo
  L15   high   "typescript": ">=5.0 <6"                        range '>=5.0 <6' floats to new releases
                                                               fix: pin the exact version (npm config set save-exact true)

Fully pinned: requirements-dev.txt
```

## What it checks

- pip requirements and constraints: anything but `==` (ranges, `~=`, `==1.*`, no version), VCS installs without a commit SHA, direct URLs without a hash, `-e` installs, `--extra-index-url` (dependency confusion) and `--trusted-host`, and pins with no `--hash`
- `pyproject.toml` `[project]` and Poetry dependencies, and `Pipfile` packages, treated more gently because libraries are meant to use ranges
- `package.json`: `^`, `~`, `*`, `x`, `latest`, ranges, git and GitHub refs without a SHA, tarball URLs, and a missing lock file; `file:`/`link:`/`workspace:` are noted and skipped
- Dockerfile `FROM` and Compose `image:`: no tag (`high`), `:latest` (`high`), a tag without `@sha256:` digest (`medium`); build stages and `scratch` are skipped
- GitHub Actions `uses:`: branches (`high`), version tags (`medium`), full 40-character SHAs, local `./` actions and digest-pinned `docker://` images pass
- `go.mod` `replace` with local paths (`info`) and `Gemfile` gems without versions or tracking a git branch

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No high-severity findings |
| `1` | At least one high-severity finding |
| `2` | The path or a `--workflows` folder does not exist |

## Scope

Reads files on disk only. It never installs anything, resolves versions or contacts a registry. The commit SHAs, hashes and image digests in the sample project are placeholders, not real artifacts.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
