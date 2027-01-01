import base64, contextlib, io, json, os, subprocess, tempfile, unittest
from unittest.mock import patch

from leakcheck.cli import main
from leakcheck.scanner import scan_text

AWS = "AKIA" + "Q" * 16


def jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256'})}.{enc({'role': role})}.{'s' * 20}"


class ScanTests(unittest.TestCase):
    def test_redacts(self):
        found = scan_text("a.py", f"k = '{AWS}'")
        self.assertEqual(found[0]["rule"], "aws-access-key")
        self.assertNotIn(AWS, json.dumps(found))

    def test_supabase_role(self):
        self.assertTrue(scan_text("a.js", jwt("service_role")))
        self.assertFalse(scan_text("a.js", jwt("anon")))

    def test_placeholder_and_env(self):
        self.assertFalse(scan_text(".env.example", 'API_KEY="your_api_key_here"'))
        self.assertEqual(scan_text("web/.env", "")[0]["rule"], "env-file")


class CliTests(unittest.TestCase):
    def test_scans_staged_content_and_hook_blocks_commit(self):
        old = os.getcwd()
        git_env = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), patch.dict(os.environ, git_env):
            os.chdir(tmp)
            try:
                run = lambda *a: subprocess.run(["git", *a], capture_output=True, text=True)
                self.assertEqual(run("init").returncode, 0)
                self.assertEqual(run("config", "user.name", "Leakcheck Test").returncode, 0)
                self.assertEqual(run("config", "user.email", "test@example.invalid").returncode, 0)
                self.assertEqual(run("config", "commit.gpgsign", "false").returncode, 0)
                with open("app.py", "w") as f:
                    f.write(f"k='{AWS}'\n")
                self.assertEqual(run("add", "app.py").returncode, 0)
                with open("app.py", "w") as f:
                    f.write("clean\n")
                self.assertEqual(main([]), 1)
                self.assertEqual(main(["--all"]), 0)
                self.assertEqual(main(["install-hook"]), 0)
                blocked = run("commit", "-m", "synthetic secret")
                self.assertNotEqual(blocked.returncode, 0)
                self.assertIn("aws-access-key", blocked.stdout + blocked.stderr)
                self.assertNotIn(AWS, blocked.stdout + blocked.stderr)
                self.assertNotEqual(run("rev-parse", "--verify", "HEAD").returncode, 0)
                self.assertEqual(run("add", "app.py").returncode, 0)
                clean = run("commit", "-m", "clean")
                self.assertEqual(clean.returncode, 0, clean.stderr)
                self.assertEqual(run("show", "HEAD:app.py").stdout, "clean\n")
            finally:
                os.chdir(old)
