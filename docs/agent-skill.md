# Leakcheck Agent Skill

The skill teaches an agent to use the existing local CLI. Install Leakcheck separately and ensure the agent has shell access to the target repository. The skill does not install software or hooks automatically.

## Client support

| Client | Skill path or installation |
| --- | --- |
| Codex | `.agents/skills/leakcheck/SKILL.md` |
| Antigravity | `.agents/skills/leakcheck/SKILL.md` |
| ChatGPT desktop | Standalone Agent Skill with `agents/openai.yaml`, where supported |
| Claude Code | `.claude/skills/leakcheck/SKILL.md` |

Codex and Antigravity discover workspace skills under `.agents/skills`. Claude Code discovers project skills under `.claude/skills`. Client versions and workspace settings can affect discovery.

For eligible ChatGPT accounts, use Plugins → Skills → Add → Upload from your computer if available. Supply the complete `.agents/skills/leakcheck` folder in the format the client accepts, including its scripts and metadata. Repository files do not automatically install a skill in ChatGPT web. Availability and local shell access depend on the host and workspace settings.

## Get the files

Clone the repository and open it in a supported client

```sh
git clone https://github.com/ayuuuworks-marketing-programing/leakcheck.git
cd leakcheck
```

Alternatively, download the repository using GitHub's Code menu and copy the entire relevant skill folder into the corresponding project directory. Keep `scripts/safe_scan.py` with the skill. No plugin or marketplace is required for project discovery.

Install the CLI using the [latest release](https://github.com/ayuuuworks-marketing-programing/leakcheck/releases/latest). The compatible v0.1.0 tagged source can also be installed with

```sh
pipx install "git+https://github.com/ayuuuworks-marketing-programing/leakcheck.git@v0.1.0"
```

See the [README](../README.md) for the wheel command. Installation requires user approval when an agent is performing it.

## Invocation

Examples include `$leakcheck` in Codex, `/leakcheck` in clients supporting skill slash commands, and `@leakcheck` in hosts that support skill mentions. Exact invocation depends on the client. A natural request such as “scan my staged files for exposed secrets” can also select the skill.

## Safety and limitations

The skill captures CLI output locally and reports counts, known rule identifiers, numeric file IDs and line numbers. Filenames and previews can contain secrets, so the helper omits them. Ask for manually sanitized paths when needed. If the helper cannot validate the output, it stops and requests a sanitized summary.

The helper resolves Git and Leakcheck from absolute PATH directories outside the repository and starts the CLI outside the repository. Use a trusted installation and PATH.

The CLI does not scan Git history or verify credentials. It has a small rule set, can miss unquoted configuration secrets and may skip binary files, symlink targets and oversized files. A clean result does not guarantee safety. The skill requires explicit approval before installing the CLI or a Git hook and never rotates credentials.

Version 0.1.1 adds portable skills and safe output handling. Scanner detection rules and CLI behavior remain unchanged.

Version 0.1.1 has no `--version` or `--debug` flag. The helper checks help and version support without exposing raw output. Without local shell and repository access, the agent must request a manually sanitized summary.
