"""Run Leakcheck locally without emitting raw scanner output or file paths."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

RULES = frozenset({
    "aws-access-key", "github-token", "stripe-live-key", "private-key",
    "jwt", "hardcoded-secret", "env-file",
})


def run(args):
    return subprocess.run(args, capture_output=True, timeout=300, check=False)


def sanitize(data):
    """Return only bounded integers and known rule names from the CLI schema."""
    if not isinstance(data, dict) or set(data) != {"scanned", "skipped", "findings"}:
        raise ValueError("unexpected schema")
    scanned, skipped, findings = data["scanned"], data["skipped"], data["findings"]
    if type(scanned) is not int or scanned < 0 or not isinstance(skipped, list) or not isinstance(findings, list):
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
    if not shutil.which("leakcheck"):
        return {"installed": False}
    help_result = run(["leakcheck", "--help"])
    version_result = run(["leakcheck", "--version"])
    root = run(["git", "rev-parse", "--show-toplevel"])
    hook_exists = None
    if root.returncode == 0:
        repo = Path(os.fsdecode(root.stdout.rstrip(b"\r\n")))
        hook = run(["git", "-C", str(repo), "rev-parse", "--git-path", "hooks/pre-commit"])
        if hook.returncode == 0:
            path = repo / os.fsdecode(hook.stdout.rstrip(b"\r\n"))
            hook_exists = os.path.lexists(path)
    return {
        "installed": True,
        "help_available": help_result.returncode == 0,
        "version_available": version_result.returncode == 0,
        "hook_exists": hook_exists,
    }


def main(args):
    if args not in ([], ["--all"], ["--check"]):
        print('{"error":"invalid-arguments"}')
        return 2
    try:
        if args == ["--check"]:
            result = check()
            print(json.dumps(result))
            return 0 if result.get("installed") and result.get("help_available") else 2
        if not shutil.which("leakcheck"):
            print('{"error":"cli-not-found"}')
            return 2
        result = run(["leakcheck", "--json", *args])
        if result.returncode not in (0, 1):
            raise ValueError("scan failed")
        safe = sanitize(json.loads(result.stdout))
        if result.returncode != int(safe["total"] > 0):
            raise ValueError("inconsistent result")
        print(json.dumps(safe))
        return result.returncode
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
        print('{"error":"local-check-failed"}')
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
