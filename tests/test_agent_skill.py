"""Validate the portable skills and exercise the local output boundary."""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRIMARY = ROOT / ".agents/skills/leakcheck"
CLAUDE = ROOT / ".claude/skills/leakcheck"


def parse_mapping(text):
    """Parse our deliberately restricted YAML subset of string mappings."""
    result = {}
    parent = None
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"( {0}| {2})([a-z][a-z0-9_]*):(?: (.+))?", line)
        if not match:
            raise ValueError("unsupported YAML syntax")
        indent, key, value = match.groups()
        target = result if not indent else parent
        if target is None or key in target:
            raise ValueError("invalid or duplicate key")
        if value is None:
            if indent:
                raise ValueError("nested mapping is unsupported")
            target[key] = {}
            parent = target[key]
        else:
            if value.startswith('"'):
                scalar = json.loads(value)
                if not isinstance(scalar, str):
                    raise ValueError("expected string")
            elif re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", value) and value.lower() not in {
                "true", "false", "null", "yes", "no", "on", "off",
            }:
                scalar = value
            else:
                raise ValueError("unsupported scalar")
            target[key] = scalar
            if not indent:
                parent = None
    if any(isinstance(value, dict) and not value for value in result.values()):
        raise ValueError("empty mapping")
    return result


def load_helper():
    spec = importlib.util.spec_from_file_location("safe_scan", PRIMARY / "scripts/safe_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SkillStructureTests(unittest.TestCase):
    def test_copies_and_frontmatter(self):
        for name in ("SKILL.md", "scripts/safe_scan.py"):
            self.assertEqual((PRIMARY / name).read_bytes(), (CLAUDE / name).read_bytes())
        skill = (PRIMARY / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill.startswith("---\n"))
        front, body = skill[4:].split("\n---\n", 1)
        meta = parse_mapping(front)
        self.assertEqual(meta["name"], PRIMARY.name)
        self.assertRegex(meta["name"], r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
        self.assertLessEqual(len(meta["name"]), 64)
        self.assertTrue(0 < len(meta["description"]) <= 1024)
        self.assertEqual(meta["license"], "MIT")
        self.assertEqual(meta["metadata"]["author"], "AyuuWorks")
        self.assertTrue(meta["metadata"]["repository"].endswith("/leakcheck"))
        for instruction in ("Never stream or paste raw", "explicit user approval",
                            "Never overwrite", "Never make provider account changes",
                            "no Git history scan"):
            self.assertIn(instruction, body)
        for relative in re.findall(r"\]\(([^)]+)\)", body):
            if "://" not in relative:
                self.assertTrue((PRIMARY / relative).is_file(), relative)

    def test_openai_metadata(self):
        ui = parse_mapping((PRIMARY / "agents/openai.yaml").read_text(encoding="utf-8"))
        self.assertEqual(set(ui), {"interface"})
        fields = ui["interface"]
        self.assertEqual(set(fields), {"display_name", "short_description", "default_prompt"})
        self.assertTrue(fields["display_name"])
        self.assertTrue(25 <= len(fields["short_description"]) <= 64)
        self.assertIn("$leakcheck", fields["default_prompt"])

    def test_documentation_links(self):
        for path in (".agents/skills/leakcheck/SKILL.md", ".claude/skills/leakcheck/SKILL.md",
                     "docs/agent-skill.md", "CHANGELOG.md"):
            self.assertTrue((ROOT / path).is_file(), path)


class OutputSafetyTests(unittest.TestCase):
    def test_repository_executables_are_never_used(self):
        env = os.environ.copy()
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
        env.pop("PYTHONPATH", None)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init"], cwd=repo, env=env, capture_output=True, check=True)
            (repo / "sample.py").write_text("print('clean')\n", encoding="utf-8")
            subprocess.run(["git", "add", "sample.py"], cwd=repo, env=env, capture_output=True, check=True)
            suffix = ".exe" if os.name == "nt" else ""
            for name in ("git", "leakcheck"):
                fake = repo / (name + suffix)
                fake.write_text("not an executable", encoding="utf-8")
                fake.chmod(0o755)
            env["PATH"] = os.pathsep.join((str(repo), ".", env["PATH"]))
            helper = str(PRIMARY / "scripts/safe_scan.py")
            for args in (["--check"], []):
                result = subprocess.run([sys.executable, helper, *args], cwd=repo, env=env,
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0)
                self.assertIsInstance(json.loads(result.stdout), dict)

    def test_rejects_unexpected_schema(self):
        helper = load_helper()
        with self.assertRaises(ValueError):
            helper.sanitize({"scanned": 0, "skipped": [], "findings": [
                {"file": "x", "line": 1, "rule": "unrecognized", "preview": "", "fix": ""}
            ]})

    def test_real_cli_canary_never_leaves_helper(self):
        canary = "Q7v9Z2m6P4r8T1w5"
        env = os.environ.copy()
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
        env.pop("PYTHONPATH", None)
        with tempfile.TemporaryDirectory() as tmp:
            def run(*args):
                return subprocess.run(args, cwd=tmp, env=env, capture_output=True, text=True)
            self.assertEqual(run("git", "init").returncode, 0)
            (Path(tmp) / (canary + ".txt")).write_text('password = "' + canary + '"\n', encoding="utf-8")
            self.assertEqual(run("git", "add", ".").returncode, 0)
            raw = run(sys.executable, "-m", "leakcheck", "--json")
            self.assertEqual(raw.returncode, 1)
            self.assertTrue(canary in raw.stdout)
            safe = run(sys.executable, str(PRIMARY / "scripts/safe_scan.py"))
            self.assertEqual(safe.returncode, 1)
            self.assertFalse(canary in safe.stdout + safe.stderr)
            data = json.loads(safe.stdout)
            self.assertEqual(data["total"], 1)
            self.assertEqual(data["findings"][0]["rule"], "hardcoded-secret")
            self.assertEqual(set(data["findings"][0]), {"file_id", "line", "rule"})
            env["GIT_OBJECT_DIRECTORY"] = ".git/objects"
            relative_objects = run(sys.executable, str(PRIMARY / "scripts/safe_scan.py"))
            self.assertEqual(relative_objects.returncode, 1)
            self.assertFalse(canary in relative_objects.stdout + relative_objects.stderr)
            subdir = Path(tmp) / "subdir"
            subdir.mkdir()
            nested = subprocess.run(
                [sys.executable, str(PRIMARY / "scripts/safe_scan.py")],
                cwd=subdir, env=env, capture_output=True, text=True,
            )
            self.assertEqual(nested.returncode, 1)
            self.assertFalse(canary in nested.stdout + nested.stderr)
            del env["GIT_OBJECT_DIRECTORY"]
            all_files = run(sys.executable, str(PRIMARY / "scripts/safe_scan.py"), "--all")
            self.assertEqual(all_files.returncode, 1)
            self.assertFalse(canary in all_files.stdout + all_files.stderr)
            check = run(sys.executable, str(PRIMARY / "scripts/safe_scan.py"), "--check")
            self.assertEqual(check.returncode, 0)
            self.assertFalse(json.loads(check.stdout)["version_available"])

    def test_error_and_unknown_arguments_do_not_echo(self):
        helper = load_helper()
        canary = "Q7v9Z2m6P4r8T1w5"
        import contextlib
        import io
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(helper.main([canary]), 2)
        self.assertFalse(canary in output.getvalue())
