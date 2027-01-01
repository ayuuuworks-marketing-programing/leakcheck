import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

from .scanner import scan_text

MAX_BYTES = 1_000_000


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True).stdout


def collect(root, everything):
    if everything:
        out = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    else:
        out = git(root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT")
    for name in filter(None, out.split(b"\0")):
        path = os.fsdecode(name)
        if everything:
            file = root / path
            if file.is_symlink() or not file.is_file():
                yield path, None
                continue
            with file.open("rb") as handle:
                yield path, handle.read(MAX_BYTES + 1)
        else:
            yield path, git(root, "cat-file", "blob", f":{path}") if is_blob(root, path) else None


def is_blob(root, path):
    return not git(root, "ls-files", "-s", "--", f":(literal){path}").startswith(b"160000")


def install_hook(root):
    hook = root / os.fsdecode(git(root, "rev-parse", "--git-path", "hooks/pre-commit").strip())
    if hook.exists():
        print(f"A hook already exists at {hook}. Add 'leakcheck' to it yourself.", file=sys.stderr)
        return 2
    hook.parent.mkdir(parents=True, exist_ok=True)
    python = shlex.quote(Path(sys.executable).as_posix())
    # -P stops a folder in the scanned repo from shadowing this package
    hook.write_text(f"#!/bin/sh\nexec {python} -P -m leakcheck\n", newline="\n")
    hook.chmod(0o755)
    print(f"Installed {hook}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="leakcheck", description="Stop secrets before you commit them.")
    parser.add_argument("command", nargs="?", choices=["install-hook"])
    parser.add_argument("--all", action="store_true", help="scan all non-ignored files, not just staged")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        root = Path(os.fsdecode(git(".", "rev-parse", "--show-toplevel").rstrip(b"\r\n")))
        if args.command:
            return install_hook(root)
        findings, skipped, scanned = [], [], 0
        for path, data in collect(root, args.all):
            findings += scan_text(path, "")
            if data is None or len(data) > MAX_BYTES or b"\0" in data:
                skipped.append(path)
                continue
            scanned += 1
            findings += [f for f in scan_text(path, data.decode("utf-8", "replace")) if f["rule"] != "env-file"]
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"leakcheck could not scan: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"scanned": scanned, "skipped": skipped, "findings": findings}, indent=2))
    else:
        for f in findings:
            print(f"{f['file']}:{f['line']}  {f['rule']}  {f['preview']}\n  Fix: {f['fix']}")
        for path in skipped:
            print(f"Not checked (binary, large or link): {path}")
        print(f"{scanned} files scanned, {len(findings)} findings, {len(skipped)} not checked.")
    return 1 if findings else 0
