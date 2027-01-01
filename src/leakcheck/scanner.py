"""Secret detection rules. Findings never contain the full secret."""
import base64
import json
import re
from pathlib import PurePosixPath

ROTATE = {
    "aws": "AWS IAM > Security credentials: create a new key, switch your app, then delete the old one.",
    "github": "GitHub > Settings > Developer settings > Tokens: revoke it and create a new one.",
    "stripe": "Stripe Dashboard > Developers > API keys: roll the key.",
    "key": "Generate a new key pair and remove the old public key everywhere it is trusted.",
    "supabase": "Supabase project settings > API keys: replace the service_role key. It bypasses RLS.",
    "generic": "Revoke the value at its provider, create a new one and keep it in an ignored .env file.",
}

RULES = [
    ("aws-access-key", "aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "github", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})")),
    ("stripe-live-key", "stripe", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("private-key", "key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("jwt", "supabase", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("hardcoded-secret", "generic", re.compile(
        r"""(?i)(?:secret|password|passwd|api_?key|token)\w*["']?\s*[:=]\s*["']([^"'\s]{12,})["']""")),
]
PLACEHOLDER = re.compile(r"(?i)example|changeme|your[_-]|placeholder|dummy|xxxx|\$\{|<.*>")
SAFE_ENV = {".env.example", ".env.sample", ".env.template"}


def _is_service_role(token):
    try:
        part = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return data.get("role") == "service_role"
    except (ValueError, AttributeError):
        return False


def scan_text(path, text):
    findings = []
    name = PurePosixPath(path).name.lower()
    if (name == ".env" or name.startswith(".env.")) and name not in SAFE_ENV:
        findings.append({"rule": "env-file", "file": path, "line": 0, "preview": name,
                         "fix": "Unstage it (git rm --cached) and add it to .gitignore."})
    for number, line in enumerate(text.splitlines(), 1):
        if "leakcheck:ignore" in line:
            continue
        seen = []
        for rule, guide, pattern in RULES:
            for match in pattern.finditer(line):
                value = match.group(match.lastindex or 0)
                if rule == "jwt" and not _is_service_role(value):
                    continue
                if rule == "hardcoded-secret" and PLACEHOLDER.search(value):
                    continue
                start, end = match.span(match.lastindex or 0)
                if any(start < e and s < end for s, e in seen):
                    continue
                seen.append((start, end))
                preview = "[private key header]" if rule == "private-key" else value[:4] + "****"
                findings.append({"rule": rule, "file": path, "line": number,
                                 "preview": preview, "fix": ROTATE[guide]})
    return findings
