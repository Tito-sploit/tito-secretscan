"""File walking, matching, entropy filtering and deduplication."""

from __future__ import annotations

import fnmatch
import hashlib
import math
import os
import re
import subprocess
from dataclasses import dataclass, asdict
from typing import Iterable, Iterator, Optional, Sequence

from .detectors import RULES, SEVERITY_ORDER, Rule

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".bzr",
    "node_modules", "bower_components", "vendor",
    ".venv", "venv", "env", "virtualenv", "site-packages",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "dist", "build", "target", "out", "coverage", ".next", ".nuxt", ".svelte-kit",
    ".idea", ".gradle", ".terraform", ".terragrunt-cache",
}

SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff",
    ".pdf", ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".tgz", ".whl",
    ".so", ".dylib", ".dll", ".exe", ".bin", ".class", ".jar", ".war", ".pyc",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".ogg", ".webm",
    ".sqlite", ".sqlite3", ".db", ".mdb", ".pkl", ".npy", ".npz", ".parquet",
)

# Lockfiles are mostly hashes and resolved URLs; they drown real findings in noise.
SKIP_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Cargo.lock", "go.sum", "composer.lock", "uv.lock", "Gemfile.lock",
    "Pipfile.lock", "packages.lock.json", "mix.lock",
}

ALLOW_MARKERS = (
    "tito:allow",
    "secretscan:ignore",
    "gitleaks:allow",
    "pragma: allowlist secret",
    "nosec",
)

PLACEHOLDERS = (
    "example", "sample", "dummy", "fake", "placeholder", "changeme", "change_me",
    "change-me", "your_", "your-", "yourkey", "your-key", "insert_", "insert-",
    "xxxx", "****", "redacted", "removed", "todo", "fixme", "notreal", "not_real",
    "not-a-real", "abcdefghijklm", "0123456789", "123456789", "0000000",
    "deadbeef", "lorem",
    "localhost", "apikeyhere", "api_key_here", "secret_here", "password_here",
    "<", ">", "${", "{{", "%(", "%s", "none", "null", "undefined", "n/a",
)


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def mask(secret: str) -> str:
    """Show enough of a secret to locate it, never enough to use it."""
    if len(secret) <= 6:
        return secret[:1] + "*" * max(len(secret) - 1, 1)
    if len(secret) <= 12:
        return secret[:2] + "*" * (len(secret) - 4) + secret[-2:]
    return secret[:4] + "*" * min(len(secret) - 8, 24) + secret[-4:]


def looks_like_placeholder(secret: str) -> bool:
    low = secret.lower()
    if any(token in low for token in PLACEHOLDERS):
        return True
    # A value made of one repeated character, or a single run of the alphabet.
    if len(set(low)) <= 3:
        return True
    return False


def secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:16]


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    path: str
    line: int
    column: int
    secret: str          # masked, never the raw value
    secret_sha256: str
    entropy: float
    context: str
    description: str
    commit: Optional[str] = None
    author: Optional[str] = None
    date: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.rule_id, self.path, self.secret_sha256)

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


def _decode(data: bytes) -> Optional[str]:
    if b"\x00" in data[:8192]:
        return None
    for encoding in ("utf-8", "utf-16", "latin-1"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return None


class Scanner:
    def __init__(
        self,
        rules: Sequence[Rule] = RULES,
        max_size: int = 2 * 1024 * 1024,
        exclude: Sequence[str] = (),
        include_ext: Sequence[str] = (),
        ignore: Sequence[str] = (),
        use_entropy: bool = True,
        extra_exclude_dirs: Sequence[str] = (),
    ) -> None:
        self.rules = list(rules)
        self.max_size = max_size
        self.exclude = [pattern.strip() for pattern in exclude if pattern.strip()]
        self.include_ext = {ext if ext.startswith(".") else "." + ext for ext in include_ext}
        self.ignore = [pattern.strip() for pattern in ignore if pattern.strip()]
        self.use_entropy = use_entropy
        self.skip_dirs = SKIP_DIRS | {d for d in extra_exclude_dirs if d}
        self.files_scanned = 0
        self.bytes_scanned = 0
        self.skipped_files = 0

    # ------------------------------------------------------------------ paths
    def _excluded(self, path: str, root: str) -> bool:
        rel = os.path.relpath(path, root) if root else path
        rel = rel.replace(os.sep, "/")
        name = os.path.basename(path)
        if name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES):
            return True
        for pattern in self.exclude + self.ignore:
            if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(name, pattern):
                return True
            if pattern.rstrip("/") in rel.split("/"):
                return True
        if self.include_ext and os.path.splitext(name)[1] not in self.include_ext:
            return True
        return False

    def scan_paths(self, paths: Sequence[str]) -> list[Finding]:
        findings: list[Finding] = []
        for path in paths:
            if os.path.isfile(path):
                findings.extend(self.scan_file(path, root=os.path.dirname(path) or "."))
            elif os.path.isdir(path):
                findings.extend(self.scan_directory(path))
            else:
                raise FileNotFoundError(path)
        return _dedupe(findings)

    def scan_directory(self, root: str) -> list[Finding]:
        findings: list[Finding] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in self.skip_dirs)
            for filename in sorted(filenames):
                full = os.path.join(dirpath, filename)
                if self._excluded(full, root):
                    self.skipped_files += 1
                    continue
                findings.extend(self.scan_file(full, root=root))
        return findings

    def scan_file(self, path: str, root: str = ".") -> list[Finding]:
        try:
            size = os.path.getsize(path)
        except OSError:
            return []
        if size > self.max_size:
            self.skipped_files += 1
            return []
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            return []
        text = _decode(data)
        if text is None:
            self.skipped_files += 1
            return []
        rel = os.path.relpath(path, root).replace(os.sep, "/") if root else path
        self.files_scanned += 1
        self.bytes_scanned += len(data)
        return self.scan_text(text, rel)

    # ------------------------------------------------------------------ text
    def scan_text(self, text: str, path: str = "<text>") -> list[Finding]:
        findings: list[Finding] = []
        for number, line in enumerate(text.splitlines(), start=1):
            findings.extend(self.scan_line(line, path, number))
        return _dedupe(findings)

    def scan_line(self, line: str, path: str, number: int) -> list[Finding]:
        if len(line) > 4000:
            line = line[:4000]
        lowered = line.lower()
        if any(marker in lowered for marker in ALLOW_MARKERS):
            return []
        findings: list[Finding] = []
        for rule in self.rules:
            if not rule.matches_keywords(line):
                continue
            for match in rule.pattern.finditer(line):
                try:
                    secret = match.group(rule.secret_group)
                except IndexError:
                    continue
                if not secret:
                    continue
                if looks_like_placeholder(secret):
                    continue
                entropy = shannon_entropy(secret)
                if self.use_entropy and rule.min_entropy and entropy < rule.min_entropy:
                    continue
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        path=path,
                        line=number,
                        column=match.start(rule.secret_group) + 1,
                        secret=mask(secret),
                        secret_sha256=secret_hash(secret),
                        entropy=round(entropy, 2),
                        context=_mask_context(line, secret),
                        description=rule.description,
                    )
                )
        return findings


def _mask_context(line: str, secret: str) -> str:
    trimmed = line.strip()
    if len(trimmed) > 240:
        head = trimmed[:120]
        tail = trimmed[-100:]
        trimmed = f"{head} ... {tail}"
    return trimmed.replace(secret, mask(secret))


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    seen: dict[tuple[str, str, str], Finding] = {}
    for finding in findings:
        seen.setdefault(finding.key, finding)
    return sort_findings(seen.values())


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.rank, f.path, f.line, f.column, f.rule_id))


# --------------------------------------------------------------- git history
def is_git_repo(path: str) -> bool:
    try:
        result = subprocess.run(
            ["git", "-C", path, "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and result.stdout.strip() == "true"


def scan_git_history(
    repo: str,
    scanner: Scanner,
    since: Optional[str] = None,
    max_commits: int = 0,
) -> list[Finding]:
    """Scan every line ever added in the repository's history.

    A secret removed in a later commit is still in the history and still
    readable, so this is the mode that matters after an incident.
    """
    command = [
        "git", "-C", repo, "log", "--all", "-p", "--no-color",
        "--unified=0", "--format=commit%x01%H%x01%an%x01%aI",
    ]
    if since:
        command.append(f"--since={since}")
    if max_commits:
        command.append(f"--max-count={max_commits}")
    try:
        process = subprocess.run(command, capture_output=True, text=True, timeout=900)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"git log failed: {exc}") from exc
    if process.returncode != 0:
        raise RuntimeError(f"git log failed: {process.stderr.strip()}")

    findings: list[Finding] = []
    commit = author = date = None
    path = "<unknown>"
    new_line = 0
    for raw in process.stdout.splitlines():
        if raw.startswith("commit\x01"):
            _, commit, author, date = (raw.split("\x01") + ["", "", ""])[:4]
            path = "<unknown>"
            continue
        if raw.startswith("+++ "):
            candidate = raw[4:].strip()
            path = candidate[2:] if candidate.startswith("b/") else candidate
            continue
        if raw.startswith("--- ") or raw.startswith("diff --git") or raw.startswith("index "):
            continue
        if raw.startswith("@@"):
            new_line = _hunk_start(raw)
            continue
        if raw.startswith("+"):
            line = raw[1:]
            for finding in scanner.scan_line(line, path, new_line):
                finding.commit = commit
                finding.author = author
                finding.date = date
                findings.append(finding)
            new_line += 1
    scanner.files_scanned += 0
    return _dedupe(findings)


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _hunk_start(header: str) -> int:
    match = _HUNK.match(header)
    return int(match.group(1)) if match else 0


# ------------------------------------------------------------------ baselines
def load_baseline(path: str) -> set[tuple[str, str, str]]:
    import json

    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    keys: set[tuple[str, str, str]] = set()
    for item in payload.get("findings", payload if isinstance(payload, list) else []):
        try:
            keys.add((item["rule_id"], item["path"], item["secret_sha256"]))
        except (KeyError, TypeError):
            continue
    return keys


def load_ignore_file(path: str) -> list[str]:
    patterns: list[str] = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(line)
    except OSError:
        pass
    return patterns
