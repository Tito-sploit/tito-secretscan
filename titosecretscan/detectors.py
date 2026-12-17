"""Detection rules for Tito SecretScan.

Each rule is a regular expression with an optional minimum Shannon entropy
for the captured secret and an optional list of context keywords that must
appear on the same line. Keyword gating keeps the generic rules quiet on
prose and on documentation.

Rules are data, not code: adding a detector means adding a Rule to RULES.
No rule ever makes a network request, so scanning a repository never tells
anybody that a secret was found.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Pattern, Sequence

CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"

SEVERITY_ORDER = {LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    pattern: Pattern[str]
    description: str
    secret_group: int = 1
    min_entropy: float = 0.0
    keywords: Sequence[str] = field(default_factory=tuple)

    def matches_keywords(self, line: str) -> bool:
        if not self.keywords:
            return True
        low = line.lower()
        return any(word in low for word in self.keywords)


def _r(
    rule_id: str,
    name: str,
    severity: str,
    pattern: str,
    description: str,
    secret_group: int = 1,
    min_entropy: float = 0.0,
    keywords: Sequence[str] = (),
    flags: int = 0,
) -> Rule:
    return Rule(
        id=rule_id,
        name=name,
        severity=severity,
        pattern=re.compile(pattern, flags),
        description=description,
        secret_group=secret_group,
        min_entropy=min_entropy,
        keywords=tuple(keywords),
    )


RULES: tuple[Rule, ...] = (
    # ---------------------------------------------------------------- cloud
    _r(
        "aws-access-key-id",
        "AWS access key ID",
        HIGH,
        r"(?<![A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|ANPA|ANVA|APKA)[A-Z0-9]{16})(?![A-Z0-9])",
        "An AWS access key ID. Pair it with the secret access key to call AWS APIs; "
        "an ID alone still identifies the account and can be used for enumeration.",
        min_entropy=3.0,
    ),
    _r(
        "aws-secret-access-key",
        "AWS secret access key",
        CRITICAL,
        r"(?<![A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
        "A 40 character value shaped like an AWS secret access key.",
        min_entropy=4.2,
        keywords=("aws", "secret_access_key", "secretaccesskey", "aws_secret"),
    ),
    _r(
        "gcp-api-key",
        "Google API key",
        HIGH,
        r"\b(AIza[0-9A-Za-z_\-]{35})\b",
        "A Google API key. Usable against any API the key's project has enabled.",
    ),
    _r(
        "gcp-oauth-client-secret",
        "Google OAuth client secret",
        HIGH,
        r"\b(GOCSPX-[0-9A-Za-z_\-]{28})\b",
        "A Google OAuth client secret.",
    ),
    _r(
        "azure-storage-key",
        "Azure storage account key",
        CRITICAL,
        r"(?i)accountkey\s*=\s*([A-Za-z0-9+/=]{60,})",
        "An Azure storage account key, which grants full control of the storage account.",
        min_entropy=4.5,
    ),
    _r(
        "azure-sas-token",
        "Azure SAS token",
        MEDIUM,
        r"[?&]sig=([A-Za-z0-9%+/=]{20,})",
        "An Azure shared access signature, which grants time limited access to a resource.",
        min_entropy=4.0,
    ),
    _r(
        "digitalocean-token",
        "DigitalOcean token",
        HIGH,
        r"\b(do[opr]_v1_[0-9a-f]{64})\b",
        "A DigitalOcean API, OAuth or refresh token.",
    ),
    _r(
        "cloudflare-api-token",
        "Cloudflare API token",
        HIGH,
        r"(?i)cloudflare[a-z0-9_]*\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{40})[\"']?",
        "A Cloudflare API token in an assignment.",
        min_entropy=4.0,
    ),
    # ------------------------------------------------------------ code hosts
    _r(
        "github-pat",
        "GitHub personal access token",
        HIGH,
        r"\b(gh[pousr]_[0-9A-Za-z]{36,255})\b",
        "A GitHub personal access token. Depending on scope it can read private "
        "repositories or push code.",
    ),
    _r(
        "github-fine-grained-pat",
        "GitHub fine grained token",
        HIGH,
        r"\b(github_pat_[0-9A-Za-z_]{60,255})\b",
        "A GitHub fine grained personal access token.",
    ),
    _r(
        "gitlab-pat",
        "GitLab personal access token",
        HIGH,
        r"\b(glpat-[0-9A-Za-z_\-]{20,})\b",
        "A GitLab personal access token.",
    ),
    _r(
        "gitlab-runner-token",
        "GitLab runner token",
        HIGH,
        r"\b(GR1348941[0-9A-Za-z_\-]{20})\b",
        "A GitLab runner registration token.",
    ),
    _r(
        "bitbucket-app-password",
        "Bitbucket app password",
        HIGH,
        r"(?i)bitbucket[a-z0-9_]*\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{32})[\"']?",
        "A Bitbucket app password in an assignment.",
        min_entropy=4.0,
    ),
    _r(
        "npm-token",
        "npm access token",
        HIGH,
        r"\b(npm_[0-9A-Za-z]{36})\b",
        "An npm access token, which can publish packages under the account.",
    ),
    _r(
        "pypi-token",
        "PyPI upload token",
        HIGH,
        r"\b(pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_\-]{50,})\b",
        "A PyPI API token, which can publish releases.",
    ),
    # ---------------------------------------------------------------- payment
    _r(
        "stripe-live-key",
        "Stripe live secret key",
        CRITICAL,
        r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b",
        "A Stripe live secret or restricted key. It can read charges and move money.",
    ),
    _r(
        "stripe-test-key",
        "Stripe test secret key",
        LOW,
        r"\b((?:sk|rk)_test_[0-9A-Za-z]{20,})\b",
        "A Stripe test key. Not live money, but keep test and live keys separate.",
    ),
    _r(
        "square-token",
        "Square access token",
        HIGH,
        r"\b(sq0(?:atp|csp|idp)-[0-9A-Za-z_\-]{22,43})\b",
        "A Square access token.",
    ),
    _r(
        "paypal-client-secret",
        "PayPal client secret",
        HIGH,
        r"(?i)paypal[a-z0-9_]*secret[a-z0-9_]*\s*[:=]\s*[\"']?([A-Za-z0-9_\-\.]{30,})[\"']?",
        "A PayPal client secret in an assignment.",
        min_entropy=4.0,
    ),
    # ------------------------------------------------------------------ mail
    _r(
        "sendgrid-key",
        "SendGrid API key",
        HIGH,
        r"\b(SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43})\b",
        "A SendGrid API key, which can send mail as the account's domains.",
    ),
    _r(
        "mailgun-key",
        "Mailgun API key",
        HIGH,
        r"\b(key-[0-9a-zA-Z]{32})\b",
        "A Mailgun API key.",
    ),
    _r(
        "mailchimp-key",
        "Mailchimp API key",
        MEDIUM,
        r"\b([0-9a-f]{32}-us[0-9]{1,2})\b",
        "A Mailchimp API key.",
    ),
    _r(
        "postmark-token",
        "Postmark server token",
        MEDIUM,
        r"(?i)postmark[a-z0-9_]*\s*[:=]\s*[\"']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\"']?",
        "A Postmark server token in an assignment.",
    ),
    # ------------------------------------------------------------ messaging
    _r(
        "slack-token",
        "Slack token",
        HIGH,
        r"\b(xox[abposr]-[0-9A-Za-z\-]{10,})",
        "A Slack token. Bot and user tokens can read channel history and post messages.",
    ),
    _r(
        "slack-webhook",
        "Slack incoming webhook",
        MEDIUM,
        r"(https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+)",
        "A Slack incoming webhook URL. Anyone holding it can post into the channel.",
    ),
    _r(
        "discord-bot-token",
        "Discord bot token",
        HIGH,
        r"\b([MN][0-9A-Za-z_\-]{23,25}\.[0-9A-Za-z_\-]{6}\.[0-9A-Za-z_\-]{27,40})\b",
        "A Discord bot token.",
    ),
    _r(
        "discord-webhook",
        "Discord webhook URL",
        MEDIUM,
        r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+)",
        "A Discord webhook URL. Anyone holding it can post into the channel.",
    ),
    _r(
        "telegram-bot-token",
        "Telegram bot token",
        HIGH,
        r"\b(\d{8,10}:AA[0-9A-Za-z_\-]{33})\b",
        "A Telegram bot token.",
    ),
    _r(
        "twilio-api-key",
        "Twilio API key",
        HIGH,
        r"\b(SK[0-9a-fA-F]{32})\b",
        "A Twilio API key SID. Useless without its secret, but it identifies the account.",
    ),
    _r(
        "twilio-account-sid",
        "Twilio account SID",
        LOW,
        r"\b(AC[0-9a-fA-F]{32})\b",
        "A Twilio account SID. Not a secret on its own; listed for completeness.",
    ),
    # ------------------------------------------------------------------ AI
    _r(
        "openai-key",
        "OpenAI API key",
        HIGH,
        r"\b(sk-(?:proj-|svcacct-|admin-)?[0-9A-Za-z_\-]{32,})\b",
        "An OpenAI API key, billed to the owning account.",
    ),
    _r(
        "anthropic-key",
        "Anthropic API key",
        HIGH,
        r"\b(sk-ant-[0-9A-Za-z_\-]{24,})\b",
        "An Anthropic API key.",
    ),
    _r(
        "huggingface-token",
        "Hugging Face token",
        MEDIUM,
        r"\b(hf_[0-9A-Za-z]{30,})\b",
        "A Hugging Face access token.",
    ),
    _r(
        "replicate-token",
        "Replicate API token",
        MEDIUM,
        r"\b(r8_[0-9A-Za-z]{30,})\b",
        "A Replicate API token.",
    ),
    # ------------------------------------------------------------- platform
    _r(
        "heroku-api-key",
        "Heroku API key",
        HIGH,
        r"(?i)heroku[a-z0-9_]*\s*[:=]\s*[\"']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[\"']?",
        "A Heroku API key in an assignment.",
    ),
    _r(
        "notion-token",
        "Notion integration token",
        HIGH,
        r"\b(secret_[0-9A-Za-z]{43})\b",
        "A Notion integration token, which can read every page shared with it.",
    ),
    _r(
        "linear-token",
        "Linear API key",
        MEDIUM,
        r"\b(lin_api_[0-9A-Za-z]{40})\b",
        "A Linear API key.",
    ),
    _r(
        "shopify-token",
        "Shopify access token",
        HIGH,
        r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b",
        "A Shopify access token.",
    ),
    _r(
        "terraform-cloud-token",
        "Terraform Cloud token",
        HIGH,
        r"\b([A-Za-z0-9]{14}\.atlasv1\.[0-9A-Za-z_\-]{60,})\b",
        "A Terraform Cloud API token.",
    ),
    _r(
        "grafana-service-token",
        "Grafana service account token",
        HIGH,
        r"\b(glsa_[0-9A-Za-z]{32})\b",
        "A Grafana service account token.",
    ),
    _r(
        "hashicorp-vault-token",
        "HashiCorp Vault token",
        HIGH,
        r"\b(hvs\.[0-9A-Za-z_\-]{24,})\b",
        "A HashiCorp Vault service token.",
    ),
    _r(
        "postman-api-key",
        "Postman API key",
        MEDIUM,
        r"\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34})\b",
        "A Postman API key.",
    ),
    _r(
        "mapbox-token",
        "Mapbox access token",
        LOW,
        r"\b(pk\.[0-9A-Za-z]{60,})\b",
        "A Mapbox public token. Public by design; flag it only if the project is private.",
    ),
    _r(
        "datadog-api-key",
        "Datadog API key",
        MEDIUM,
        r"\b([0-9a-f]{32})\b",
        "A 32 character hex value in a Datadog setting.",
        min_entropy=4.0,
        keywords=("datadog", "dd_api_key", "dd_application_key"),
    ),
    _r(
        "age-secret-key",
        "age encryption secret key",
        CRITICAL,
        r"\b(AGE-SECRET-KEY-1[0-9A-Z]{58})\b",
        "An age private key, which decrypts everything encrypted to it.",
    ),
    # --------------------------------------------------------- keys and auth
    _r(
        "private-key-block",
        "Private key block",
        CRITICAL,
        r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)",
        "A private key embedded in the file. Move it to a secret store and rotate it.",
    ),
    _r(
        "jwt",
        "JSON Web Token",
        MEDIUM,
        r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b",
        "A JSON Web Token. Long lived tokens carry the identity and rights of whoever "
        "they were issued to.",
        min_entropy=4.0,
    ),
    _r(
        "basic-auth-url",
        "Credentials in URL",
        HIGH,
        r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]{1,64}:([^/\s@]{6,})@[^\s\"']+",
        "A password embedded in a URL. It leaks into logs, proxies and shell history.",
        min_entropy=2.5,
    ),
    _r(
        "db-connection-string",
        "Database URL with password",
        HIGH,
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|oracle)://[^:\s/]{1,64}:([^@\s/]{6,})@",
        "A database connection string with an inline password.",
        min_entropy=2.5,
    ),
    _r(
        "smtp-credentials",
        "SMTP credentials",
        MEDIUM,
        r"(?i)(?:smtp|mail)_(?:password|pass|pwd)\s*[:=]\s*[\"']?([^\s\"']{8,})[\"']?",
        "SMTP credentials, which usually allow sending mail as the domain.",
        min_entropy=3.0,
    ),
    # -------------------------------------------------------------- generic
    _r(
        "generic-secret-assignment",
        "Hardcoded secret in an assignment",
        MEDIUM,
        r"(?i)\b(?:api[_\-]?key|apikey|api[_\-]?secret|auth[_\-]?token|access[_\-]?token|"
        r"refresh[_\-]?token|client[_\-]?secret|secret[_\-]?key|private[_\-]?key|"
        r"app[_\-]?secret|encryption[_\-]?key|signing[_\-]?key|master[_\-]?key|"
        r"webhook[_\-]?secret)\b\s*[:=]\s*[\"']([^\"'\s]{8,120})[\"']",
        "A secret-looking value assigned to a secret-looking name.",
        min_entropy=3.5,
    ),
    _r(
        "generic-password-assignment",
        "Hardcoded password",
        HIGH,
        r"(?i)\b(?:password|passwd|pwd|passphrase)\b\s*[:=]\s*[\"']([^\"'\s]{6,120})[\"']",
        "A password assigned in source. Passwords belong in a secret store or the "
        "environment, never in the repository.",
        min_entropy=2.5,
    ),
)

RULES_BY_ID = {rule.id: rule for rule in RULES}
