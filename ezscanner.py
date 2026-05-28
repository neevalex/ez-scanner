#!/usr/bin/env python3
"""
Recursive malicious code scanner for source/text files that you have downloaded from sketchy internet sites.

What it does:
- Walks a target directory recursively
- Scans text-like files for suspicious patterns and obfuscation markers
- Assigns a risk score and risk level per file
- Prints file path, risk level, score, and brief findings

This is a heuristic scanner, not a guarantee of compromise detection.
But should detect most of the common "sketchy code" shit patterns that are often found in malicious payloads, webshells, and obfuscated scripts. It's designed to be fast and easy to use for quick triage of downloaded code.
"""

from __future__ import annotations

import argparse
import math
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Iterable

MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_FINDINGS_PER_FILE = 6


@dataclass(frozen=True)
class Rule:
    name: str
    regex: re.Pattern[str]
    score: int
    description: str


RULES: list[Rule] = [
    Rule(
        "obfuscated_js_eval",
        re.compile(r"\b(eval\s*\(|Function\s*\(|setTimeout\s*\(\s*['\"])", re.IGNORECASE),
        3,
        "Dynamic JS execution pattern",
    ),
    Rule(
        "base64_decode_usage",
        re.compile(r"\b(atob\s*\(|base64_decode\s*\(|Buffer\.from\s*\([^,]+,\s*['\"]base64['\"])", re.IGNORECASE),
        3,
        "Base64 decoding logic",
    ),
    Rule(
        "suspicious_powershell_encoded",
        re.compile(r"\b(powershell(\.exe)?\b[^\n]{0,120}-enc(odedcommand)?\b|Invoke-Expression\b|\bIEX\b)", re.IGNORECASE),
        5,
        "Obfuscated PowerShell execution",
    ),
    Rule(
        "shell_download_execute",
        re.compile(r"(curl|wget)\b[^\n]{0,160}(\||;|&&)\s*(sh|bash|zsh|python|perl)\b", re.IGNORECASE),
        6,
        "Download-and-execute shell chain",
    ),
    Rule(
        "python_shell_exec",
        re.compile(r"\b(os\.system\s*\(|subprocess\.(Popen|run|call)\s*\([^\n]{0,120}shell\s*=\s*True)", re.IGNORECASE),
        2,
        "Shell execution from Python",
    ),
    Rule(
        "php_code_injection",
        re.compile(r"\b(assert\s*\(|create_function\s*\(|preg_replace\s*\([^\n]{0,120}/e['\"])", re.IGNORECASE),
        4,
        "Potential PHP code injection primitive",
    ),
    Rule(
        "exfil_network",
        re.compile(r"\b(fetch\s*\(|XMLHttpRequest|navigator\.sendBeacon\s*\(|requests\.(post|get)\s*\(|socket\.|webhook|discord\.com/api/webhooks|api\.telegram\.org)", re.IGNORECASE),
        3,
        "Data exfiltration/network send primitive",
    ),
    Rule(
        "suspicious_encoding_chain",
        re.compile(r"\b(gzinflate\s*\(|str_rot13\s*\(|fromCharCode\s*\(|unescape\s*\()", re.IGNORECASE),
        3,
        "String deobfuscation/decoder chain",
    ),
    Rule(
        "persistence_artifacts",
        re.compile(r"\b(crontab\b|/etc/cron\.|rc\.local|LaunchAgents|Run\\\\|Startup\\\\)", re.IGNORECASE),
        4,
        "Persistence mechanism indicator",
    ),
]

LONG_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){10,}")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".rst",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".conf",
    ".env",
    ".xml",
    ".html",
    ".htm",
    ".css",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".py",
    ".php",
    ".go",
    ".java",
    ".kt",
    ".rb",
    ".pl",
    ".ps1",
    ".sh",
    ".bash",
    ".zsh",
    ".sql",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".rs",
    ".swift",
    ".vue",
    ".svelte",
}

SKIP_DIRS = {
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".next",
    ".idea",
    ".vscode",
}

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
}


def colorize(text: str, *styles: str) -> str:
    if not sys.stdout.isatty():
        return text
    return "".join(ANSI[s] for s in styles) + text + ANSI["reset"]


def colorize_stderr(text: str, *styles: str) -> str:
    if not sys.stderr.isatty():
        return text
    return "".join(ANSI[s] for s in styles) + text + ANSI["reset"]


@dataclass
class Finding:
    score: int
    description: str
    line: int | None = None
    snippet: str | None = None


@dataclass
class FileReport:
    path: str
    score: int
    risk: str
    findings: list[Finding]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def line_number_for_index(content: str, index: int) -> int:
    return content.count("\n", 0, index) + 1


def snippet_for_index(content: str, index: int, max_len: int = 140) -> str:
    line_start = content.rfind("\n", 0, index) + 1
    line_end = content.find("\n", index)
    if line_end == -1:
        line_end = len(content)
    snippet = content[line_start:line_end].strip()
    if len(snippet) > max_len:
        return snippet[: max_len - 3] + "..."
    return snippet


def risk_from_score(score: int) -> str:
    if score >= 15:
        return "CRITICAL"
    if score >= 10:
        return "HIGH"
    if score >= 5:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def is_probably_text(path: str) -> bool:
    _, ext = os.path.splitext(path.lower())
    if ext in TEXT_EXTENSIONS:
        return True

    try:
        with open(path, "rb") as f:
            chunk = f.read(2048)
    except OSError:
        return False

    if not chunk:
        return False
    if b"\x00" in chunk:
        return False

    printable = sum(1 for b in chunk if b in b"\t\n\r\f\v" or 32 <= b <= 126)
    ratio = printable / len(chunk)
    return ratio > 0.85


def read_text_file(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_FILE_SIZE_BYTES + 1)
    except OSError:
        return None

    if len(raw) > MAX_FILE_SIZE_BYTES:
        return None

    for enc in ("utf-8", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def analyze_text(content: str) -> list[Finding]:
    findings: list[Finding] = []

    for rule in RULES:
        match = rule.regex.search(content)
        if match:
            idx = match.start()
            findings.append(
                Finding(
                    rule.score,
                    rule.description,
                    line=line_number_for_index(content, idx),
                    snippet=snippet_for_index(content, idx),
                )
            )

    long_b64_matches = LONG_BASE64_RE.findall(content)
    if long_b64_matches:
        match = LONG_BASE64_RE.search(content)
        if match:
            idx = match.start()
            findings.append(
                Finding(
                    4,
                    f"Long Base64-like blobs ({len(long_b64_matches)})",
                    line=line_number_for_index(content, idx),
                    snippet=snippet_for_index(content, idx),
                )
            )

    hex_escape_matches = HEX_ESCAPE_RE.findall(content)
    if hex_escape_matches:
        match = HEX_ESCAPE_RE.search(content)
        if match:
            idx = match.start()
            findings.append(
                Finding(
                    3,
                    f"Repeated hex-escape obfuscation ({len(hex_escape_matches)})",
                    line=line_number_for_index(content, idx),
                    snippet=snippet_for_index(content, idx),
                )
            )

    urls = URL_RE.findall(content)
    suspicious_hosts = [u for u in urls if any(x in u.lower() for x in ("pastebin", "webhook", "discord.com/api/webhooks", "ngrok", "telegram"))]
    if suspicious_hosts:
        suspicious_url_match = None
        for url_match in URL_RE.finditer(content):
            if any(x in url_match.group(0).lower() for x in ("pastebin", "webhook", "discord.com/api/webhooks", "ngrok", "telegram")):
                suspicious_url_match = url_match
                break
        if suspicious_url_match:
            idx = suspicious_url_match.start()
            findings.append(
                Finding(
                    4,
                    f"Suspicious external endpoints ({len(suspicious_hosts)})",
                    line=line_number_for_index(content, idx),
                    snippet=snippet_for_index(content, idx),
                )
            )

    # Compound heuristic: sensitive access + network send is higher risk than either alone.
    lowered = content.lower()
    sensitive_markers = ("document.cookie", "password", "passwd", "token", "api_key", "sessionid", "localstorage")
    network_markers = ("sendbeacon", "xmlhttprequest", "fetch(", "requests.post", "webhook")
    if any(s in lowered for s in sensitive_markers) and any(n in lowered for n in network_markers):
        trigger_idx = None
        for marker in sensitive_markers:
            pos = lowered.find(marker)
            if pos != -1:
                trigger_idx = pos
                break
        findings.append(
            Finding(
                6,
                "Possible credential/cookie exfiltration chain",
                line=line_number_for_index(content, trigger_idx if trigger_idx is not None else 0),
                snippet=snippet_for_index(content, trigger_idx if trigger_idx is not None else 0),
            )
        )

    # High-entropy long strings can indicate packed payloads.
    for token in re.findall(r"[A-Za-z0-9+/=_-]{80,}", content):
        if shannon_entropy(token) >= 4.5:
            idx = content.find(token)
            findings.append(
                Finding(
                    2,
                    "High-entropy encoded string",
                    line=line_number_for_index(content, idx if idx >= 0 else 0),
                    snippet=snippet_for_index(content, idx if idx >= 0 else 0),
                )
            )
            break

    return findings


def iter_files(root: str) -> Iterable[str]:
    for current_root, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            path = os.path.join(current_root, filename)
            yield path


def render_progress(scanned: int, total: int, current_path: str, start_ts: float) -> None:
    if not sys.stderr.isatty() or total <= 0:
        return

    spinner = "|/-\\"
    frame = spinner[scanned % len(spinner)]
    width = 24
    ratio = min(max(scanned / total, 0.0), 1.0)
    filled = int(width * ratio)
    bar = "#" * filled + "." * (width - filled)
    elapsed = max(time.time() - start_ts, 0.001)
    speed = scanned / elapsed
    short_name = os.path.basename(current_path)[:26]

    line = (
        f"\r{colorize_stderr(frame, 'cyan', 'bold')} "
        f"{colorize_stderr('Scanning', 'bold')} "
        f"[{colorize_stderr(bar, 'blue')}] "
        f"{colorize_stderr(f'{scanned}/{total}', 'yellow')} "
        f"{colorize_stderr(f'{speed:,.1f} files/s', 'dim')} "
        f"{colorize_stderr(short_name, 'magenta')}"
    )
    sys.stderr.write(line)
    sys.stderr.flush()


def scan_directory(root: str, min_score: int) -> list[FileReport]:
    reports: list[FileReport] = []
    all_files = list(iter_files(root))
    total_files = len(all_files)
    start_ts = time.time()

    for idx, path in enumerate(all_files, start=1):
        if idx == 1 or idx % 40 == 0 or idx == total_files:
            render_progress(idx, total_files, path, start_ts)

        if not is_probably_text(path):
            continue

        content = read_text_file(path)
        if content is None:
            continue

        findings = analyze_text(content)
        if not findings:
            continue

        score = sum(f.score for f in findings)
        if score < min_score:
            continue

        findings_sorted = sorted(findings, key=lambda f: f.score, reverse=True)
        brief_findings: list[Finding] = []
        seen: set[tuple[str, int | None]] = set()
        for finding in findings_sorted:
            key = (finding.description, finding.line)
            if key not in seen:
                seen.add(key)
                brief_findings.append(finding)
            if len(brief_findings) >= MAX_FINDINGS_PER_FILE:
                break

        reports.append(
            FileReport(
                path=os.path.relpath(path, root),
                score=score,
                risk=risk_from_score(score),
                findings=brief_findings,
            )
        )

    if sys.stderr.isatty() and total_files > 0:
        elapsed = time.time() - start_ts
        sys.stderr.write(
            "\r"
            + colorize_stderr(
                f"Scan complete: {total_files} files in {elapsed:.2f}s".ljust(90),
                "green",
                "bold",
            )
            + "\n"
        )
        sys.stderr.flush()

    reports.sort(key=lambda r: (r.score, r.path), reverse=True)
    return reports


def print_report(reports: list[FileReport], scanned_root: str) -> None:
    print(format_report(reports, scanned_root, use_color=True), end="")


def format_report(reports: list[FileReport], scanned_root: str, use_color: bool) -> str:
    def fmt(text: str, *styles: str) -> str:
        if not use_color:
            return text
        return colorize(text, *styles)

    lines: list[str] = []
    lines.append(fmt("Malicious Pattern Scan Report", "bold", "cyan"))
    lines.append(fmt(f"Scan root: {os.path.abspath(scanned_root)}", "dim"))
    lines.append(fmt(f"Suspicious files found: {len(reports)}", "bold", "yellow"))
    lines.append(fmt("=" * 96, "dim"))

    if not reports:
        lines.append(fmt("No suspicious patterns matched by current heuristics.", "green", "bold"))
        return "\n".join(lines) + "\n"

    for report in reports:
        risk_style = {
            "CRITICAL": ("red", "bold"),
            "HIGH": ("red",),
            "MEDIUM": ("yellow",),
            "LOW": ("blue",),
            "NONE": ("green",),
        }.get(report.risk, ("reset",))

        lines.append(fmt(f"File: {report.path}", "bold"))
        lines.append(
            "Risk: "
            + fmt(report.risk, *risk_style)
            + f"  Score: {fmt(str(report.score), 'magenta', 'bold')}"
        )
        lines.append(fmt("Findings:", "cyan"))
        for finding in report.findings:
            line_label = f"L{finding.line}" if finding.line is not None else "L?"
            snippet = finding.snippet or "(snippet unavailable)"
            lines.append(
                "  - "
                + fmt(f"[{line_label}]", "magenta")
                + " "
                + fmt(finding.description, "dim")
                + " | "
                + fmt(snippet, "dim")
            )
        lines.append(fmt("-" * 96, "dim"))

    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Recursively scan text/code files for suspicious or malicious patterns."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=1,
        help="Minimum risk score required to include a file in output (default: 1)",
    )
    parser.add_argument(
        "--output",
        default="",
        help="Write report to a file path (plain text, no ANSI colors)",
    )
    return parser


def parse_args() -> argparse.Namespace:
    parser = build_parser()
    return parser.parse_args()


def main() -> int:
    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help()
        return 0

    args = parser.parse_args()
    root = os.path.abspath(args.target)

    if not os.path.isdir(root):
        print(f"Error: target is not a directory: {root}")
        return 2

    reports = scan_directory(root, min_score=max(args.min_score, 1))
    print_report(reports, root)

    if args.output:
        report_text = format_report(reports, root, use_color=False)
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report_text)
            print(colorize(f"Report saved to: {args.output}", "green", "bold"))
        except OSError as exc:
            print(colorize(f"Error writing report to {args.output}: {exc}", "red", "bold"))
            return 3

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
