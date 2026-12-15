# gh-forkguard

Find undeclared derivatives of a GitHub repository (forks, forks-of-forks, pushed clones, ZIP-init
hard forks and find-and-replace rebrands), then audit whether they kept the upstream license and
attribution. Python 3.12+, standard library only, no dependencies. GPL-3.0-or-later.

## Usage

```sh
export GITHUB_TOKEN=ghp_...                          # code search needs a token
python -m forkguard scan owner/repo                  # fork network + code/repo search
python -m forkguard trace owner/upstream owner/suspect
python -m forkguard report [owner/repo] [--format md|json|notice] [-o outdir]
python -m forkguard ui [--port 8765] [--no-open]     # local dashboard
```

State lives in a SQLite file (`--db`, default `forkguard.db`, or `FORKGUARD_DB`). Re-runs revalidate
API responses with `If-None-Match`, so unchanged data costs no rate limit. Code search sends up
to 8 distinctive upstream strings or identifiers, one per query and 6.5 s apart, which stays under
GitHub's limit of 10 code searches per minute. It only covers repositories GitHub has indexed, so no
hits is not proof that no copy exists; use `trace` to check a specific suspect. Repository files
come from one zipball request and are cached by blob SHA, so a fork's unchanged files are downloaded
once. A scan skips any candidate that takes over 60 s to download and says so; `trace` has no such
limit, so use it to check a skipped one.

`report -o DIR` writes `report.md`, `report.json` and `notices/<owner>__<repo>.txt`, one plain-text
compliance notice for each repository with violations.

## How it decides

| Signal | Module |
|---|---|
| Shared commit or root-tree SHA → 100 | `fingerprint.score` |
| Byte-identical files, weighted by size × entropy, boilerplate ignored | `fingerprint.exact_overlap` |
| Token-normalized k-gram winnowing (Python, C/C++ incl. headers, C#, JS/TS, Rust); survives renames, reformatting and comment stripping | `fingerprint.winnow_overlap` |
| Directory/file topology | `fingerprint.topology_similarity` |
| LICENSE removed/altered/relicensed, manifest license and authors (`pyproject.toml`, `package.json`, `Cargo.toml`, `CMakeLists.txt`, `*.vcxproj`), stripped copyright headers, missing attribution | `compliance.audit` |
| `GPL-2.0-only` vs `GPL-2.0-or-later` from SPDX tags or the "any later version" preamble (strictly `-only` when neither is present); relabelling between GPL-2.0-only and GPL-3.0 is a `license_incompatible` error | `compliance.audit` |

Derivative types: `fork` (GitHub fork network), `detached` (shares git history but isn't linked),
`zip-init` (mostly byte-identical files, fresh history) and `rebrand` (matches only after normalization).

## Dashboard

`python -m forkguard ui` serves a local workbench on 127.0.0.1. It shows an ancestry tree you can
pan and zoom: solid edges are GitHub forks and dashed edges are inferred hard forks. You can filter
by All, Hard forks or Violations. Each node opens an inspector with matched file SHA-256s, the
similarity breakdown, a license diff, the findings and a copyable compliance notice. You can start
scans and traces from the header. Job endpoints accept only same-host JSON requests.

## Development

```sh
python -m unittest discover -s tests -t .
```

The tests use an in-memory GitHub fake (`tests/fakegh.py`) and make no network calls.
`.github/workflows/forkguard.yml` runs the tests and a weekly scan that uploads the report.
