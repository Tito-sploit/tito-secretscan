# Tito SecretScan

[![tests](https://github.com/Tito-sploit/tito-secretscan/actions/workflows/tests.yml/badge.svg)](https://github.com/Tito-sploit/tito-secretscan/actions/workflows/tests.yml)

A repository secret scanner written with the Python standard library. It looks for leaked API keys, access tokens, private keys and passwords in a codebase and reports them with a location, a masked value and a severity, in text, JSON, SARIF, CSV or Markdown.

It is built for two jobs: checking a repository before it goes public, and answering "what leaked?" after one already did. The second job needs git history, so `--git-history` scans every line ever committed, not just the files as they are today.

- 52 detectors covering cloud, code hosts, payment, mail, messaging, AI and platform credentials, plus generic password and secret assignment rules.
- Entropy filtering and placeholder detection to keep false positives down.
- Secrets are masked everywhere: in the console, in JSON, in SARIF and in CSV. The raw value is never printed and never written to a report.
- No network requests. Scanning a repository never tells a provider, or an attacker, that a secret was found.
- Exit codes for CI: `0` clean, `1` findings at or above the threshold, `2` error.

## Install

Python 3.8 or newer, no third-party packages.

```sh
git clone https://github.com/Tito-sploit/tito-secretscan.git
cd tito-secretscan
python3 -m titosecretscan --help
```

Or install it as a command:

```sh
pip install .
tito-secretscan . --fail-on high
```

## Use

Scan the current directory:

```sh
python3 -m titosecretscan
```

Scan one project, write a report, and fail the run on high findings:

```sh
python3 -m titosecretscan ~/projects/api --format markdown --output scan.md --fail-on high
```

Scan everything ever committed, which is what you need after a leak:

```sh
python3 -m titosecretscan . --git-history --format json --output history.json
```

Scan only what is staged, for a pre-commit hook:

```sh
python3 -m titosecretscan . --staged --fail-on high
```

Read the detector list:

```sh
python3 -m titosecretscan --list-rules
```

## What a finding looks like

```
[HIGH] github-pat  GitHub personal access token
  src/config.py:42:10
  secret: ghp_************************2dF7   entropy 5.17
  GITHUB_TOKEN = "ghp_************************2dF7"
```

The line is masked before it reaches any output format, so a report is safe to attach to a ticket or send to a client.

## Options

| Option | What it does |
| --- | --- |
| `paths` | Files or directories to scan. Default: the current directory. |
| `--format` | `text`, `json`, `sarif`, `csv` or `markdown`. |
| `--output FILE` | Write the report to a file. |
| `--fail-on` | Lowest severity that fails the run: `never`, `low`, `medium`, `high`, `critical`. Default `high`. |
| `--severity` | Only report findings at or above this severity. |
| `--baseline FILE` | Suppress findings already accepted in an earlier JSON report. |
| `--ignore-file FILE` | Glob patterns to skip. Default `.titosecretscanignore`. |
| `--exclude GLOB` | One more glob to skip. Repeatable. |
| `--include-ext EXT` | Only scan these extensions. Repeatable. |
| `--max-size BYTES` | Skip files larger than this. Default 2 MB. |
| `--git-history` | Scan every line ever added in the git history. |
| `--staged` | Scan only staged changes. |
| `--since DATE` | With `--git-history`, only commits since this date. |
| `--no-entropy` | Disable entropy filtering. Noisier. |
| `--no-context` | Hide the source line in text output. |

## Accepted findings

Two ways to say "we know about this one":

1. A comment on the line: `# tito:allow`, `# nosec`, `# gitleaks:allow` or `# pragma: allowlist secret`.
2. A baseline file. The first JSON report becomes the baseline; later runs hide anything already in it, so a new leak stands out:

```sh
python3 -m titosecretscan . --format json --output .secretscan-baseline.json
python3 -m titosecretscan . --baseline .secretscan-baseline.json
```

## Ignoring files

`.titosecretscanignore` takes one glob per line, `#` for comments:

```
tests/fixtures/*
docs/examples/*
*.min.js
```

The scanner already skips `.git`, dependency directories, build output, binaries, media, lockfiles and anything over the size limit.

## In CI

SARIF output is the format GitHub code scanning reads. A workflow that scans every push:

```yaml
name: secret scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # needed for --git-history
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python3 -m titosecretscan . --format sarif --output results.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

A pre-commit hook, `.git/hooks/pre-commit`:

```sh
#!/bin/sh
python3 -m titosecretscan . --staged --fail-on high || {
  echo "Commit blocked: staged secret found. Rotate it, then remove it from the change."
  exit 1
}
```

## Detectors

Run `--list-rules` for the full table with descriptions. The groups:

- **Cloud**: AWS access key ID and secret, Google API key and OAuth client secret, Azure storage key and SAS token, DigitalOcean, Cloudflare.
- **Code hosts**: GitHub personal and fine-grained tokens, GitLab personal and runner tokens, Bitbucket app password, npm, PyPI.
- **Payment**: Stripe live and test keys, Square, PayPal.
- **Mail**: SendGrid, Mailgun, Mailchimp, Postmark.
- **Messaging**: Slack tokens and webhooks, Discord bot tokens and webhooks, Telegram bot tokens, Twilio.
- **AI**: OpenAI, Anthropic, Hugging Face, Replicate.
- **Platform**: Heroku, Notion, Linear, Shopify, Terraform Cloud, Grafana, HashiCorp Vault, Postman, Mapbox, Datadog, age.
- **Keys and auth**: private key blocks, JWTs, credentials in URLs, database URLs with passwords, SMTP credentials.
- **Generic**: secret-looking assignments and hardcoded passwords, gated by entropy and context.

## Limits

- A regex scanner finds shapes, not intent. Expect some false positives in test fixtures and documentation, and use the baseline for them.
- A clean scan does not mean a repository is clean. Secrets can be split across lines, encoded, generated at runtime, or held in a place this tool does not read, such as git notes, release assets or a CI secret store.
- Only scan repositories you own or have written permission to review. A scan reads every file it is pointed at.
- Detection is not remediation. Rotate the credential first, then remove it from the code, then rewrite history if the repository was ever public.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## Licence

MIT. See `LICENSE`.
