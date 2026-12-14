# gh-forkguard

Detect undeclared forks (ZIP-init hard forks, find-and-replace rebrands) of a repository and audit
whether they kept its license and attribution. Python 3.12+, standard library only. GPL-3.0-or-later.

Phase 1 modules: `forkguard.fingerprint` (0–100 ancestry score, search seeds), `forkguard.compliance`
(license/attribution audit), `forkguard.store` (SQLite cache).

    python -m unittest discover -s tests -v
