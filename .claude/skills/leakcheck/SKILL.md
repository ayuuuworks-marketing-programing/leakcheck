---
name: leakcheck
description: "Scan Git repositories for leaked secrets and exposed API keys, inspect staged files before committing, review possible credential exposure, generate a sanitized JSON summary, or inspect the Leakcheck pre-commit hook. Use for requests about leaked credentials or Git secret hygiene. Avoid unrelated architecture reviews and ordinary code quality checks."
license: MIT
metadata:
  author: "AyuuWorks"
  repository: "https://github.com/ayuuuworks-marketing-programing/leakcheck"
---

# Leakcheck

Use the existing local Leakcheck CLI for secret-pattern scans. This requires local shell access, Git, Python 3.11+ and the CLI. Treat findings as possible matches until a person verifies them. Work only in the repository the user authorized.

## Check the environment

Use the [safe output helper](scripts/safe_scan.py) from this skill directory, with the working directory set to the target repository. Substitute the actual skill directory in the commands below.

```sh
python <skill-directory>/scripts/safe_scan.py --check
```

The helper captures `leakcheck --help` and `leakcheck --version` locally. Version 0.1.1 supports help but has no version flag. If the CLI is missing or help fails, explain the [latest release](https://github.com/ayuuuworks-marketing-programing/leakcheck/releases/latest) and ask permission before installing anything. These commands install the compatible v0.1.0 CLI.

```sh
pipx install "https://github.com/ayuuuworks-marketing-programing/leakcheck/releases/download/v0.1.0/ayuus_leakcheck-0.1.0-py3-none-any.whl"
```

The tagged source installation is also available with Git and pipx

```sh
pipx install "git+https://github.com/ayuuuworks-marketing-programing/leakcheck.git@v0.1.0"
```

If shell or repository access is unavailable, explain the limitation and ask for a manually sanitized summary.

## Scan safely

- Default `leakcheck` scans staged index content, including when the working file differs. Use the helper without flags for this scope.
- `leakcheck --all` scans tracked and non-ignored untracked working-tree files. Use the helper with `--all` when the user requests that scope.
- `leakcheck --json` emits findings, scanned count and skipped paths. The helper uses this mode and returns only counts, allowlisted rule names, per-scan numeric file IDs and line numbers.

```sh
python <skill-directory>/scripts/safe_scan.py
python <skill-directory>/scripts/safe_scan.py --all
```

Raw terminal output, JSON, errors, filenames and previews can contain secrets. Never stream or paste raw scanner output into the conversation. Never print full credentials or reproduce candidates in recommendations. The helper intentionally omits paths, previews and fix text. If locations are needed, ask the user for manually sanitized repository-relative paths and lines. If the helper fails or its schema changes, stop and request a manually sanitized summary. Do not fall back to displaying raw output.

The helper resolves tools from absolute PATH directories outside the repository and starts the CLI outside the repository. If trusted tools cannot be found, stop and ask the user to check their installation and PATH.

Do not send scanner output, source files or credentials to external services. Never upload findings to online scanners, authenticate with discovered credentials, or commit generated reports containing secret material. Do not rotate, revoke or delete credentials automatically.

## Hook installation

`leakcheck install-hook` writes a Git pre-commit hook that runs the staged scan. The helper's `--check` reports whether a hook exists when the repository can be resolved. Check this before proposing installation. If the hook status is unknown, resolve it first. Never overwrite an existing hook. If one exists, explain how the owner can integrate Leakcheck while preserving existing behavior.

Explain the change and ask for explicit user approval before running `leakcheck install-hook`. A scan alone never authorizes hook installation. Capture installation output locally and report only success or failure. Future Git commits may print sensitive filenames or previews, so capture their output when operating as an agent.

## Report and remediate

Report scope, total findings, possible matches by rule and available line numbers. Use sanitized paths only when verified safe. The tool does not confirm validity or assign confidence or severity. Distinguish confirmed exposure from unverified matches and false positives using evidence.

Recommend removing hardcoded values, rotating or revoking confirmed exposed credentials through their provider, using environment variables or secret storage, reviewing history for committed secrets, and rescanning. Exclude false positives only when doing so will not hide real leaks. Deleting a pushed value is insufficient. Never make provider account changes yourself.

## Limits

There is no Git history scan. The rule set is small, and generic detection can miss unquoted YAML or configuration secrets. Binary files, symlink targets and oversized files may be skipped. Matches can be false positives and a clean scan cannot guarantee safety. Review skipped counts and recommend another scan after remediation. Leakcheck does not replace a secret-management process.
