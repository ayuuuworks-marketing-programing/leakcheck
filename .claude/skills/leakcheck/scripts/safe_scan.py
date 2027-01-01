"""Run Leakcheck locally without emitting raw scanner output or file paths."""

import json
import os
from pathlib import Path
import subprocess
import sys

RULES = frozenset({
    "aws-access-key", "github-token", "stripe-live-key", "private-key",
    "jwt", "hardcoded-secret", "env-file",
})


def repository_root():
    current = Path.cwd().resolve()
    for directory in (current, *current.parents):
        if (directory / ".git").exists():
            return directory
    return None


def trusted_directories(root):
    blocked = (Path.cwd().resolve(),) if root is None else (root, Path.cwd().resolve())
    directories = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip('"')
        directory = Path(entry)
        if not entry or not directory.is_absolute():
            continue
        try:
            directory = directory.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if directory.is_dir() and not any(directory.is_relative_to(p) for p in blocked):
            if directory not in directories:
                directories.append(directory)
    return directories


def resolve_tool(name, root):
    # Never search the current directory or relative PATH entries on Windows.
    filename = name + ".exe" if os.name == "nt" else name
    blocked = (Path.cwd().resolve(),) if root is None else (root, Path.cwd().resolve())
    for directory in trusted_directories(root):
        candidate = directory / filename
        try:
            candidate = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if any(candidate.is_relative_to(p) for p in blocked):
            continue
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def run(args, **kwargs):
    return subprocess.run(args, capture_output=True, timeout=300, check=False, **kwargs)


def git_value(git, root, *options):
    result = run([str(git), "-C", str(root), "rev-parse", *options])
    if result.returncode:
        raise ValueError("repository unavailable")
    value = os.fsdecode(result.stdout.rstrip(b"\r\n"))
    path = Path(value)
    if not path.is_absolute():
        raise ValueError("invalid repository path")
    return path.resolve()


def sanitize(data):
    """Return only bounded integers and known rule names from the CLI schema."""
    if not isinstance(data, dict) or set(data) != {"scanned", "skipped", "findings"}:
        raise ValueError("unexpected schema")
    scanned, skipped, findings = data["scanned"], data["skipped"], data["findings"]
    if type(scanned) is not int or not 0 <= scanned <= 2147483647:
        raise ValueError("unexpected schema")
    if not isinstance(skipped, list) or not isinstance(findings, list):
        raise ValueError("unexpected schema")
    files = {}
    safe = []
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != {"file", "line", "rule", "preview", "fix"}:
            raise ValueError("unexpected finding")
        path, line, rule = finding["file"], finding["line"], finding["rule"]
        if not isinstance(path, str) or type(line) is not int or not 0 <= line <= 2147483647:
            raise ValueError("unexpected location")
        if not isinstance(rule, str) or rule not in RULES:
            raise ValueError("unexpected rule")
        file_id = files.setdefault(path, len(files) + 1)
        safe.append({"file_id": file_id, "line": line, "rule": rule})
    return {"scanned": scanned, "skipped": len(skipped), "total": len(safe), "findings": safe}


def check():
    root = repository_root()
    cli = resolve_tool("leakcheck", root)
    git = resolve_tool("git", root)
    if not cli:
        return {"installed": False}
    help_result = run([str(cli), "--help"], cwd=cli.parent)
    version_result = run([str(cli), "--version"], cwd=cli.parent)
    hook_exists = None
    if root and git:
        result = run([str(git), "-C", str(root), "rev-parse", "--git-path", "hooks/pre-commit"])
        if result.returncode == 0:
            path = root / os.fsdecode(result.stdout.rstrip(b"\r\n"))
            hook_exists = os.path.lexists(path)
    return {
        "installed": True,
        "help_available": help_result.returncode == 0,
        "version_available": version_result.returncode == 0,
        "hook_exists": hook_exists,
    }


def scan(args):
    root = repository_root()
    if not root:
        raise ValueError("repository unavailable")
    cli, git = resolve_tool("leakcheck", root), resolve_tool("git", root)
    if not cli or not git:
        raise ValueError("trusted tools unavailable")
    if git_value(git, root, "--show-toplevel") != root:
        raise ValueError("unexpected repository")
    git_dir = git_value(git, root, "--absolute-git-dir")
    env = os.environ.copy()
    env["GIT_DIR"] = str(git_dir)
    env["GIT_WORK_TREE"] = str(root)
    git_paths = {
        "GIT_INDEX_FILE": ("--git-path", "index"),
        "GIT_OBJECT_DIRECTORY": ("--git-path", "objects"),
        "GIT_COMMON_DIR": ("--git-common-dir",),
    }
    for key, options in git_paths.items():
        if env.get(key):
            env[key] = str(git_value(git, root, "--path-format=absolute", *options))
    directories = [git.parent, *trusted_directories(root)]
    env["PATH"] = os.pathsep.join(str(p) for p in dict.fromkeys(directories))
    # The CLI invokes Git by name. Start it outside the repository as well.
    result = run([str(cli), "--json", *args], cwd=git.parent, env=env)
    if result.returncode not in (0, 1):
        raise ValueError("scan failed")
    safe = sanitize(json.loads(result.stdout))
    if result.returncode != int(safe["total"] > 0):
        raise ValueError("inconsistent result")
    return result.returncode, safe


def main(args):
    if args not in ([], ["--all"], ["--check"]):
        print('{"error":"invalid-arguments"}')
        return 2
    try:
        if args == ["--check"]:
            result = check()
            print(json.dumps(result))
            return 0 if result.get("installed") and result.get("help_available") else 2
        code, safe = scan(args)
        print(json.dumps(safe))
        return code
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError):
        print('{"error":"local-check-failed"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
