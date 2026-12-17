"""Command line interface for Tito SecretScan."""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Optional, Sequence

from . import __version__
from .detectors import RULES, SEVERITY_ORDER, Rule
from .engine import (
    Scanner,
    is_git_repo,
    load_baseline,
    load_ignore_file,
    scan_git_history,
    sort_findings,
)
from .reporters import (
    render_csv,
    render_json,
    render_markdown,
    render_sarif,
    render_text,
    severity_counts,
)

FAIL_LEVELS = ("never", "low", "medium", "high", "critical")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tito-secretscan",
        description="Find leaked tokens, keys and passwords in a repository.",
        epilog=(
            "Exit codes: 0 clean, 1 findings at or above --fail-on, 2 error. "
            "The tool makes no network requests, so a scan never tells anyone "
            "that a secret was found."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to scan (default: the current directory).",
    )
    parser.add_argument("--format", "-f", choices=("text", "json", "sarif", "csv", "markdown"),
                        default="text", help="Report format (default: text).")
    parser.add_argument("--output", "-o", help="Write the report to this file instead of stdout.")
    parser.add_argument("--fail-on", choices=FAIL_LEVELS, default="high",
                        help="Lowest severity that makes the scan fail (default: high).")
    parser.add_argument("--severity", choices=("low", "medium", "high", "critical"),
                        help="Only report findings at or above this severity.")
    parser.add_argument("--baseline", help="JSON report of accepted findings to suppress.")
    parser.add_argument("--ignore-file", default=".titosecretscanignore",
                        help="File of glob patterns to skip (default: .titosecretscanignore).")
    parser.add_argument("--exclude", action="append", default=[],
                        help="Additional glob to skip. Repeatable.")
    parser.add_argument("--include-ext", action="append", default=[],
                        help="Only scan these extensions, for example --include-ext py. Repeatable.")
    parser.add_argument("--max-size", type=int, default=2 * 1024 * 1024,
                        help="Skip files larger than this many bytes (default: 2 MB).")
    parser.add_argument("--git-history", action="store_true",
                        help="Scan every line ever added in the git history, not just the worktree.")
    parser.add_argument("--staged", action="store_true",
                        help="Scan only what is staged for commit (pre-commit use).")
    parser.add_argument("--since", help="With --git-history, only commits since this date.")
    parser.add_argument("--no-entropy", action="store_true",
                        help="Disable entropy filtering (noisier, but catches low-entropy secrets).")
    parser.add_argument("--no-context", action="store_true",
                        help="Hide the source line in text output.")
    parser.add_argument("--no-colour", "--no-color", dest="no_colour", action="store_true",
                        help="Disable ANSI colour in text output.")
    parser.add_argument("--list-rules", action="store_true", help="Print every detector and exit.")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Print nothing but the summary line in text mode.")
    parser.add_argument("--version", action="version", version=f"Tito SecretScan {__version__}")
    return parser


def list_rules(rules: Sequence[Rule]) -> str:
    lines = [f"{len(rules)} detectors", ""]
    for rule in sorted(rules, key=lambda r: (-SEVERITY_ORDER[r.severity], r.id)):
        lines.append(f"{rule.severity:<8} {rule.id:<28} {rule.name}")
        lines.append(f"{'':<8} {rule.description}")
    return "\n".join(lines)


def _staged_files(repo: str) -> list[str]:
    import subprocess

    result = subprocess.run(
        ["git", "-C", repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "git diff failed")
    return [os.path.join(repo, name) for name in result.stdout.splitlines() if name.strip()]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(list_rules(RULES))
        return 0

    paths = args.paths or ["."]
    for path in paths:
        if not os.path.exists(path):
            print(f"error: no such file or directory: {path}", file=sys.stderr)
            return 2

    ignore_patterns = load_ignore_file(args.ignore_file) if args.ignore_file else []
    scanner = Scanner(
        max_size=args.max_size,
        exclude=args.exclude,
        include_ext=args.include_ext,
        ignore=ignore_patterns,
        use_entropy=not args.no_entropy,
    )

    started = time.time()
    findings = []
    mode = "worktree"
    try:
        if args.git_history or args.staged:
            repo = paths[0] if os.path.isdir(paths[0]) else os.path.dirname(paths[0]) or "."
            if not is_git_repo(repo):
                print(f"error: {repo} is not a git repository", file=sys.stderr)
                return 2
            if args.staged:
                mode = "staged"
                files = _staged_files(repo)
                findings = scanner.scan_paths(files) if files else []
            else:
                mode = "git history"
                findings = scan_git_history(repo, scanner, since=args.since)
        else:
            findings = scanner.scan_paths(paths)
    except (RuntimeError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = sort_findings(findings)

    if args.severity:
        floor = SEVERITY_ORDER[args.severity]
        findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]

    suppressed = 0
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read baseline {args.baseline}: {exc}", file=sys.stderr)
            return 2
        kept = [f for f in findings if f.key not in baseline]
        suppressed = len(findings) - len(kept)
        findings = kept

    duration = time.time() - started
    stats = {
        "version": __version__,
        "files_scanned": scanner.files_scanned,
        "bytes_scanned": scanner.bytes_scanned,
        "duration": duration,
        "suppressed": suppressed,
        "mode": mode,
    }

    colour = sys.stdout.isatty() and not args.no_colour and args.format == "text"
    if args.format == "text":
        if args.quiet:
            counts = severity_counts(findings)
            summary = ", ".join(f"{k} {v}" for k, v in counts.items() if v)
            report = f"{len(findings)} finding(s)" + (f": {summary}" if summary else "")
        else:
            report = render_text(findings, stats, colour=colour, show_context=not args.no_context)
    elif args.format == "json":
        report = render_json(findings, stats)
    elif args.format == "sarif":
        report = render_sarif(findings, stats)
    elif args.format == "csv":
        report = render_csv(findings)
    else:
        report = render_markdown(findings, stats)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report if report.endswith("\n") else report + "\n")
        if args.format == "text" and not args.quiet:
            print(f"Report written to {args.output}")
    else:
        print(report)

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
