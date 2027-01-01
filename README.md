# leakcheck

Blocks secrets before they reach a commit, and tells you how to rotate them.
Runs locally: no network, account or database. Needs Python 3.11+ and Git.

## Quick start
Install the GitHub release with pipx

    pipx install "git+https://github.com/ayuuuworks-marketing-programing/leakcheck.git@v0.1.0"

For a local development install

    pipx install .

Then inside your own Git repository:

    leakcheck                # scan staged files
    leakcheck --all          # scan all non-ignored files
    leakcheck install-hook   # block bad commits
    leakcheck --json

Exit codes: 0 no findings, 1 findings, 2 could not scan.
Add `leakcheck:ignore` on a line to skip a false positive.

## Limits
- Does **not** scan Git history.
- Detects a small set of patterns, so a clean result is not proof of safety.
- The generic rule only catches quoted values. Unquoted secrets in YAML or
  config files can be missed.
- Binary files, links and files over 1 MB are listed as not checked.
- If a secret was already pushed, rotate it. Deleting the line is not enough.
