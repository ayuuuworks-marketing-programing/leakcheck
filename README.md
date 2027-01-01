# LEAKCHECK

**Stop secrets before they reach your commits.**

A local-first Python CLI that scans Git files for exposed credentials and provides remediation guidance.

[![Tests](https://github.com/ayuuuworks-marketing-programing/leakcheck/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/ayuuuworks-marketing-programing/leakcheck/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/ayuuuworks-marketing-programing/leakcheck)](https://github.com/ayuuuworks-marketing-programing/leakcheck/releases/latest)
[![MIT license](https://img.shields.io/github/license/ayuuuworks-marketing-programing/leakcheck)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

## Overview

Secrets can accidentally enter a commit through source files or configuration. Leakcheck checks staged content before a commit and can scan tracked and non-ignored untracked files on demand. An optional Git pre-commit hook runs the staged scan when you commit.

Scanning runs locally without a network connection, database or account. Findings include a partial preview and guidance for rotating the affected credential.

## What it checks

- AWS access key IDs, GitHub tokens and Stripe live key patterns.
- Private key headers and Supabase service-role JWTs.
- Quoted hardcoded values associated with names such as `password`, `token` and `api_key`.
- `.env` files, with exceptions for `.env.example`, `.env.sample` and `.env.template`.

These are pattern matches. Leakcheck does not validate whether a credential is active.

## Installation

The [latest release](https://github.com/ayuuuworks-marketing-programing/leakcheck/releases/latest) lists current wheel and source downloads. The following commands install the compatible v0.1.0 CLI.

Install the tagged version with pipx and Git.

```sh
pipx install "git+https://github.com/ayuuuworks-marketing-programing/leakcheck.git@v0.1.0"
```

Alternatively, install the wheel from the [v0.1.0 release](https://github.com/ayuuuworks-marketing-programing/leakcheck/releases/tag/v0.1.0).

```sh
pipx install "https://github.com/ayuuuworks-marketing-programing/leakcheck/releases/download/v0.1.0/ayuus_leakcheck-0.1.0-py3-none-any.whl"
```

Download `SHA256SUMS` from the release to verify the wheel or source distribution before installation.

## Usage

Run these commands inside a Git repository.

```sh
leakcheck                # scan the Git index
leakcheck --all          # scan tracked and non-ignored untracked files
leakcheck install-hook   # install a pre-commit hook
leakcheck --json         # emit JSON findings
```

The default scan reads staged content, even if the working file has changed. `--all` reads working-tree files. The hook runs the default scan and refuses to replace an existing hook. Add `leakcheck:ignore` to a line to suppress its content findings.

| Exit code | Meaning |
| --- | --- |
| `0` | No findings, or hook installed successfully |
| `1` | Findings detected |
| `2` | Scan or installation could not complete |

A scan can return `0` with files listed as not checked. Review the skipped files in the output.

## AI Agent Integration

Developers can use Leakcheck directly through the Python CLI. AI coding agents can use the same CLI through the portable Agent Skill.

- [Codex and Antigravity skill](.agents/skills/leakcheck/SKILL.md)
- [Claude Code skill](.claude/skills/leakcheck/SKILL.md)
- [Installation and client guide](docs/agent-skill.md)

Clone the repository to use the project skill in a supported client, or download the skill folder for a supported standalone workflow. In Codex, try `$leakcheck` to request a staged scan. Client invocation varies.

The skill captures and sanitizes scanner output. It requires approval before installation or hook changes. Local shell and repository access are necessary, and a clean scan cannot guarantee safety.

Version 0.1.1 adds agent guidance and output handling. Scanner detection rules and CLI behavior remain unchanged.

## Example output

Illustrative output for a synthetic AWS access key ID.

```text
app.py:1  aws-access-key  AKIA****
  Fix: AWS IAM > Security credentials: create a new key, switch your app, then delete the old one.
1 files scanned, 1 findings, 0 not checked.
```

## Security and limitations

- Git history is not scanned.
- The rule set is small. Generic detection requires quoted values and can miss unquoted secrets in YAML or config files.
- Binary files, symlinks and files larger than 1 MB are not checked for their contents. Symlink targets are not followed.
- A clean scan does not guarantee a repository is secure.
- If a secret has already been pushed, revoke or rotate it at the provider. Removing the line alone does not invalidate the credential.

## Technical details

- Python 3.11+ and Git are required.
- Scanning requires no network, database or account.
- CI runs on Windows, Linux and macOS 15.
- Distributed under the [MIT license](LICENSE).

## Contributing

Clone the repository, create a virtual environment and install the project in editable mode.

```sh
git clone https://github.com/ayuuuworks-marketing-programing/leakcheck.git
cd leakcheck
python -m venv .venv
# Activate .venv for your shell before continuing.
python -m pip install -e .
python -m unittest discover -s tests -v
```
