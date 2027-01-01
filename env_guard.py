#!/usr/bin/env python3
"""env-guard — audit a .env file before you commit or share it.

A .env file is where real secrets live: API keys, database passwords,
tokens. One careless commit, screenshot or paste into a chat can hand
them to anyone. This tool reads the file first and reports what it
finds — hard-coded secrets, known token shapes, database URLs with the
password inside, weak passwords, debug flags, wildcard CORS, plain
HTTP endpoints and disabled TLS verification — with line numbers, a
0-100 score and a grade. Secret values are never printed back.

Zero dependencies. Usage:

    python env_guard.py .env
    python env_guard.py --json .env.example
    cat .env | python env_guard.py -
    python env_guard.py --fail-on warning .env

Exit code is 1 when a finding at or above --fail-on (default: error)
is present, 2 when the input cannot be read, else 0 — so it drops
straight into CI or a pre-commit hook as a gate.

Built by Taha Ahsan.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}
SEVERITY_PENALTY = {"info": 3, "warning": 10, "error": 25}

# KEY=value, optional export prefix, optional quotes around the value.
ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*)$")
SECRET_KEY_RE = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|API_?KEY|ACCESS_?KEY|"
    r"AUTH|CREDENTIAL|_KEY$)", re.IGNORECASE)
TOKEN_SHAPE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|"
    r"glpat-[A-Za-z0-9_-]{16,})")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
                    r"[A-Za-z0-9_-]{10,}\b")
# scheme://user:password@host — password embedded in the URL.
URL_PASSWORD_RE = re.compile(
    r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@", re.IGNORECASE)
HTTP_URL_RE = re.compile(r"\bhttp://([A-Za-z0-9.-]+)", re.IGNORECASE)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
WEAK_VALUES = {
    "password", "password123", "123456", "12345678", "admin", "admin123",
    "letmein", "qwerty", "secret", "changeme", "default", "test",
    "root", "pass", "1234", "0000", "111111",
}
# Values that are obviously placeholders, not real secrets.
PLACEHOLDER_RE = re.compile(
    r"(your[-_]|example|placeholder|change[-_]?me|xxx+|<[^>]+>|"
    r"\$\{[^}]+\}|replace[-_]?me|insert[-_]|todo|none|null|"
    r"^\*+$|^\.+$)", re.IGNORECASE)
DEBUG_KEYS = {"DEBUG", "FLASK_DEBUG", "DJANGO_DEBUG", "APP_DEBUG"}
TLS_OFF_KEYS = {
    "NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY",
    "SSL_VERIFY", "TLS_VERIFY", "VERIFY_SSL", "CURL_SSL_VERIFY",
}
CORS_KEYS = re.compile(r"CORS", re.IGNORECASE)
TRUTHY = {"true", "1", "yes", "on"}
FALSY = {"false", "0", "no", "off"}


@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    message: str
    advice: str


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _unquote(value: str) -> tuple[str, bool]:
    """Return (value without surrounding quotes, was_quoted)."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1], True
    # Strip a trailing inline comment on unquoted values.
    if " #" in value:
        value = value.split(" #", 1)[0].rstrip()
    return value, False


def _looks_like_real_secret(value: str) -> bool:
    """Long, mixed-character values are treated as real secrets."""
    if len(value) < 16 or PLACEHOLDER_RE.search(value):
        return False
    classes = sum(bool(re.search(pat, value)) for pat in
                  (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 3


def audit(text: str) -> dict:
    """Audit .env text; return score, grade and findings."""
    lines = text.splitlines()
    findings: list[Finding] = []

    def add(rule, severity, line, message, advice):
        findings.append(Finding(rule, severity, line, message, advice))

    seen_keys: dict[str, int] = {}

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if PRIVATE_KEY_RE.search(raw):
            add("EG102", "error", idx,
                "A private key block is stored in this file.",
                "Move private keys to a secrets manager or a file "
                "outside version control, and rotate this key.")
            continue

        match = ASSIGN_RE.match(raw)
        if not match:
            continue
        key, raw_value = match.group(1), match.group(2)
        value, quoted = _unquote(raw_value)
        upper_key = key.upper()
        is_secret_key = bool(SECRET_KEY_RE.search(key))
        placeholder = bool(PLACEHOLDER_RE.search(value)) if value else False

        if upper_key in seen_keys:
            add("EG110", "info", idx,
                f"{key} is defined again (first set on line "
                f"{seen_keys[upper_key]}); most loaders keep the last "
                f"value, which is easy to misread.",
                "Keep one definition per key.")
        else:
            seen_keys[upper_key] = idx

        if not value:
            if is_secret_key:
                add("EG111", "info", idx,
                    f"{key} is empty; the app may fail at runtime or "
                    f"fall back to an insecure default.",
                    "Set it in the real environment, or document that "
                    "it is intentionally optional.")
            continue

        if TOKEN_SHAPE_RE.search(value):
            add("EG103", "error", idx,
                f"{key} holds a value shaped like a real provider "
                f"token (value not shown).",
                "Revoke/rotate it if this file was ever shared, and "
                "load it from a secrets manager instead.")
        elif JWT_RE.search(value):
            add("EG114", "warning", idx,
                f"{key} holds a JWT; tokens expire and leak identity "
                f"claims, so they do not belong in a shared .env.",
                "Mint tokens at runtime instead of storing one.")
        elif is_secret_key and _looks_like_real_secret(value):
            add("EG101", "error", idx,
                f"{key} looks like a real hard-coded secret "
                f"(value not shown).",
                "Keep real secrets out of files you commit or share; "
                "use a secrets manager or CI secret store.")

        url_pw = URL_PASSWORD_RE.search(value)
        if url_pw and not PLACEHOLDER_RE.search(url_pw.group(1)):
            add("EG104", "error", idx,
                f"{key} is a URL with the password embedded in it "
                f"(value not shown).",
                "Split credentials out of the URL or load the whole "
                "URL from a secrets manager; rotate the password if "
                "this file was shared.")

        if is_secret_key and value.lower() in WEAK_VALUES:
            add("EG105", "warning", idx,
                f"{key} uses a common weak password value.",
                "Use a long random value, generated per environment.")

        if upper_key in DEBUG_KEYS and value.lower() in TRUTHY:
            add("EG106", "warning", idx,
                f"{key} is on; debug mode can expose stack traces, "
                f"settings and an interactive console in production.",
                "Turn debug off outside local development.")
        if upper_key in ("NODE_ENV", "APP_ENV", "ENVIRONMENT") and \
                value.lower() in ("development", "dev", "local"):
            add("EG106", "warning", idx,
                f"{key}={value.lower()} selects a development "
                f"environment, which often relaxes security checks.",
                "Set the production environment explicitly where this "
                "file is deployed.")

        if CORS_KEYS.search(key) and value.strip() in ("*", "'*'", '"*"'):
            add("EG107", "warning", idx,
                f"{key} allows every origin (*); any website can call "
                f"this API from a visitor's browser.",
                "List the exact origins you trust instead of *.")

        for host in HTTP_URL_RE.findall(value):
            if host.lower() not in LOCAL_HOSTS:
                add("EG108", "warning", idx,
                    f"{key} points at a plain http:// endpoint "
                    f"({host}); traffic, including credentials, is "
                    f"unencrypted.",
                    "Use https:// for anything beyond localhost.")
                break

        if upper_key in TLS_OFF_KEYS and value.lower() in FALSY:
            add("EG109", "warning", idx,
                f"{key} disables TLS certificate verification, so "
                f"man-in-the-middle attacks go unnoticed.",
                "Keep verification on; fix the certificate instead.")

        if "localhost" in value.lower() or "127.0.0.1" in value:
            add("EG112", "info", idx,
                f"{key} points at localhost; deployed copies of this "
                f"file will silently talk to the wrong machine.",
                "Use the real host name outside local development.")

        if not quoted and re.search(r"\s", value) and \
                not placeholder:
            add("EG113", "info", idx,
                f"{key} has spaces in an unquoted value; some loaders "
                f"truncate it at the first space.",
                "Wrap the value in quotes.")

    score = max(0, 100 - sum(SEVERITY_PENALTY[f.severity]
                              for f in findings))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.line))
    return {"score": score, "grade": _grade(score),
            "findings": [asdict(f) for f in findings]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit a .env file before you commit or share it.")
    parser.add_argument("path", help=".env file to audit, or - for stdin")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    parser.add_argument("--fail-on", default="error",
                        choices=["info", "warning", "error"],
                        help="lowest severity that fails (default error)")
    args = parser.parse_args(argv)

    try:
        if args.path == "-":
            text = sys.stdin.read()
        else:
            text = Path(args.path).read_text(encoding="utf-8",
                                             errors="replace")
    except OSError as exc:
        print(f"env-guard: cannot read {args.path}: {exc}",
              file=sys.stderr)
        return 2

    report = audit(text)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Score: {report['score']}/100  Grade: {report['grade']}")
        if not report["findings"]:
            print("No findings. Nothing here looks like a leaked "
                  "secret or an unsafe setting.")
        for finding in report["findings"]:
            print(f"  line {finding['line']:>3}  "
                  f"[{finding['severity']}] {finding['rule']}  "
                  f"{finding['message']}")
            print(f"          -> {finding['advice']}")

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f["severity"]] >= threshold
           for f in report["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
