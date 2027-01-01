# env-guard

**Audit a .env file before you commit or share it.**

A .env file is where real secrets live: API keys, database passwords,
tokens. One careless commit, screenshot or paste into a chat can hand
them to anyone. env-guard reads the file first and reports what it
finds — with line numbers, a 0–100 score and a grade. Secret values
are never printed back.

**Live demo:** https://taha080.github.io/env-guard/ — paste a .env
file, get the findings. Everything runs in your browser; nothing is
uploaded.

## Quick start

No dependencies. Python 3.9+.

```bash
python env_guard.py .env
python env_guard.py --json .env.example
cat .env | python env_guard.py -
python env_guard.py --fail-on warning .env
```

Exit code is `1` when a finding at or above `--fail-on` (default:
`error`) is present, `2` when the input cannot be read, else `0` — so
it drops straight into CI or a pre-commit hook as a gate.

Try the bundled examples:

```bash
python env_guard.py examples/safe.env    # 100/100, grade A
python env_guard.py examples/risky.env   # 0/100, grade F
```

## What it checks

| Rule | Severity | Finds |
| --- | --- | --- |
| EG101 | error | Secret-named key holding a long, mixed-character value that looks like a real hard-coded secret |
| EG102 | error | A private key block stored in the file |
| EG103 | error | Values shaped like real provider tokens (GitHub, AWS, Slack, Google, GitLab, OpenAI-style) |
| EG104 | error | URLs with the password embedded (`postgres://user:pass@host`) |
| EG105 | warning | Common weak password values (`password123`, `admin`, …) |
| EG106 | warning | `DEBUG=true` or a development environment selected |
| EG107 | warning | Wildcard CORS (`CORS_ORIGINS=*`) |
| EG108 | warning | Plain `http://` endpoints beyond localhost |
| EG109 | warning | TLS certificate verification switched off |
| EG110 | info | The same key defined twice |
| EG111 | info | Secret-named key left empty |
| EG112 | info | Endpoints pointing at localhost |
| EG113 | info | Unquoted values containing spaces |
| EG114 | warning | A stored JWT |

Placeholders are recognised and left alone: `your-api-key-here`,
`<generate-a-long-random-value>`, `${VAR}`, `changeme` and friends do
not trip the secret rules, so a clean `.env.example` scores 100.

The scan is line-based (no parser needed), so it also works on
fragments. It is a first pass, not a proof: a clean score means none
of these known-dangerous patterns are present, not that the file is
safe to publish. Real secrets belong in a secrets manager or your CI
secret store, never in a file you commit.

## Tests

```bash
python3 -m unittest discover -s tests -v   # 27 tests
```

## Built by

Taha Ahsan — part of a guard series:
[skill-guard](https://github.com/taha080/skill-guard) (AI agent
skills), [mcp-config-guard](https://github.com/taha080/mcp-config-guard)
(MCP server configs),
[actions-guard](https://github.com/taha080/actions-guard) (GitHub
Actions workflows).

MIT licence.
