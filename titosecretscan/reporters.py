"""Output formats: text, JSON, SARIF, CSV and Markdown."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from typing import Iterable, Sequence

from .detectors import CRITICAL, HIGH, LOW, MEDIUM, SEVERITY_ORDER
from .engine import Finding

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "orange": "\033[38;5;208m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "grey": "\033[90m",
}

SEVERITY_LABEL = {
    CRITICAL: ("CRITICAL", "red"),
    HIGH: ("HIGH", "orange"),
    MEDIUM: ("MEDIUM", "yellow"),
    LOW: ("LOW", "blue"),
}

SARIF_LEVEL = {CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note"}


def _paint(text: str, colour: str, colour_on: bool) -> str:
    if not colour_on:
        return text
    return f"{ANSI.get(colour, '')}{text}{ANSI['reset']}"


def severity_counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {level: counts.get(level, 0) for level in (CRITICAL, HIGH, MEDIUM, LOW)}


def render_text(
    findings: Sequence[Finding],
    stats: dict,
    colour: bool = True,
    show_context: bool = True,
) -> str:
    lines: list[str] = []
    title = "Tito SecretScan"
    lines.append(_paint(title, "bold", colour))
    lines.append(
        f"Scanned {stats.get('files_scanned', 0)} files "
        f"({stats.get('bytes_scanned', 0) / 1024:.0f} KB) "
        f"in {stats.get('duration', 0.0):.2f}s"
    )
    if stats.get("mode"):
        lines.append(f"Mode: {stats['mode']}")
    if stats.get("suppressed"):
        lines.append(f"Suppressed by baseline: {stats['suppressed']}")
    lines.append("")

    if not findings:
        lines.append(_paint("No secrets found.", "bold", colour))
        return "\n".join(lines)

    for finding in findings:
        label, colour_name = SEVERITY_LABEL.get(finding.severity, ("INFO", "grey"))
        header = (
            f"{_paint('[' + label + ']', colour_name, colour)} "
            f"{_paint(finding.rule_id, 'bold', colour)}  {finding.rule_name}"
        )
        lines.append(header)
        location = f"{finding.path}:{finding.line}:{finding.column}"
        if finding.commit:
            location += f"  (commit {finding.commit[:8]}, {finding.author})"
        lines.append(f"  {_paint(location, 'grey', colour)}")
        lines.append(f"  secret: {finding.secret}   entropy {finding.entropy}")
        if show_context and finding.context:
            lines.append(f"  {_paint(finding.context, 'dim', colour)}")
        lines.append("")

    counts = severity_counts(findings)
    summary = "  ".join(f"{level}: {count}" for level, count in counts.items() if count)
    lines.append(_paint(f"{len(findings)} finding(s)  {summary}", "bold", colour))
    return "\n".join(lines)


def render_json(findings: Sequence[Finding], stats: dict) -> str:
    payload = {
        "tool": "tito-secretscan",
        "version": stats.get("version", ""),
        "summary": {
            "findings": len(findings),
            "by_severity": severity_counts(findings),
            "files_scanned": stats.get("files_scanned", 0),
            "bytes_scanned": stats.get("bytes_scanned", 0),
            "duration_seconds": round(stats.get("duration", 0.0), 3),
            "suppressed": stats.get("suppressed", 0),
            "mode": stats.get("mode", "worktree"),
        },
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2)


def render_sarif(findings: Sequence[Finding], stats: dict) -> str:
    """SARIF 2.1.0, the format GitHub code scanning ingests."""
    used: dict[str, Finding] = {}
    for finding in findings:
        used.setdefault(finding.rule_id, finding)
    rules = []
    for rule_id, finding in sorted(used.items()):
        rules.append(
            {
                "id": rule_id,
                "name": finding.rule_name,
                "shortDescription": {"text": finding.rule_name},
                "fullDescription": {"text": finding.description},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(finding.severity, "warning")},
                "properties": {"severity": finding.severity},
            }
        )
    results = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {
                    "text": f"{finding.rule_name}: {finding.secret} "
                            f"(entropy {finding.entropy}). {finding.description}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {
                                "startLine": max(finding.line, 1),
                                "startColumn": max(finding.column, 1),
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "titoSecretScan/v1": f"{finding.rule_id}:{finding.secret_sha256}"
                },
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Tito SecretScan",
                        "informationUri": "https://github.com/Tito-sploit/tito-secretscan",
                        "version": stats.get("version", ""),
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def render_csv(findings: Sequence[Finding]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["severity", "rule_id", "rule_name", "path", "line", "column",
         "secret_masked", "entropy", "commit", "author", "date"]
    )
    for finding in findings:
        writer.writerow(
            [
                finding.severity,
                finding.rule_id,
                finding.rule_name,
                finding.path,
                finding.line,
                finding.column,
                finding.secret,
                finding.entropy,
                finding.commit or "",
                finding.author or "",
                finding.date or "",
            ]
        )
    return buffer.getvalue()


def render_markdown(findings: Sequence[Finding], stats: dict) -> str:
    counts = severity_counts(findings)
    lines = [
        "# Secret scan report",
        "",
        f"- Findings: **{len(findings)}**",
        f"- Files scanned: {stats.get('files_scanned', 0)}",
        f"- Mode: {stats.get('mode', 'worktree')}",
        f"- By severity: "
        + ", ".join(f"{level} {count}" for level, count in counts.items() if count),
        "",
    ]
    if not findings:
        lines.append("No secrets were found.")
        return "\n".join(lines) + "\n"
    lines += [
        "| Severity | Rule | Location | Secret (masked) |",
        "| --- | --- | --- | --- |",
    ]
    for finding in findings:
        location = f"{finding.path}:{finding.line}"
        if finding.commit:
            location += f" @ {finding.commit[:8]}"
        lines.append(
            f"| {finding.severity} | {finding.rule_id} | {location} | `{finding.secret}` |"
        )
    lines += [
        "",
        "Every secret listed here should be treated as compromised: rotate it first, "
        "then remove it from the code and from the repository history.",
    ]
    return "\n".join(lines) + "\n"


RENDERERS = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "csv": render_csv,
    "markdown": render_markdown,
}
