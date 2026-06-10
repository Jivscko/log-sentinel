#!/usr/bin/env python3
"""
log-sentinel: A lightweight CLI log analyzer.

Parses log files and generates summary reports with error rates,
pattern detection, and timeline analysis.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional


# --- Log format patterns ---

TIMESTAMP_PATTERNS = [
    # ISO format: 2025-01-15T10:23:45Z or 2025-01-15 10:23:45,123
    (r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[.,]?\d*)", "%Y-%m-%dT%H:%M:%S"),
    # Syslog: Jan 15 10:23:45
    (r"([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", "%b %d %H:%M:%S"),
    # Apache/Nginx: [15/Jan/2025:10:23:45 +0000]
    (r"\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\]", "%d/%b/%Y:%H:%M:%S %z"),
    # Common: 01/15/2025 10:23:45
    (r"(\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2})", "%m/%d/%Y %H:%M:%S"),
]

SEVERITY_LEVELS = {
    "DEBUG": 0, "TRACE": 0, "VERBOSE": 0,
    "INFO": 1, "NOTICE": 1,
    "WARNING": 2, "WARN": 2,
    "ERROR": 3, "ERR": 3, "SEVERE": 3,
    "CRITICAL": 4, "FATAL": 4, "PANIC": 4,
}

SEVERITY_PATTERN = re.compile(
    r"\b(DEBUG|TRACE|VERBOSE|INFO|NOTICE|WARNING|WARN|ERROR|ERR|SEVERE|CRITICAL|FATAL|PANIC)\b",
    re.IGNORECASE,
)

IP_PATTERN = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")

JSON_LOG_PATTERN = re.compile(r"^\s*\{.*\}\s*$")


@dataclass
class LogEntry:
    timestamp: Optional[datetime] = None
    severity: str = "INFO"
    message: str = ""
    ip: Optional[str] = None
    line_num: int = 0


@dataclass
class AnalysisResult:
    files: list = field(default_factory=list)
    total_lines: int = 0
    parsed_lines: int = 0
    errors: int = 0
    time_range: tuple = (None, None)
    severity_counts: dict = field(default_factory=lambda: Counter())
    hourly_counts: dict = field(default_factory=lambda: defaultdict(lambda: {"total": 0, "errors": 0}))
    top_messages: list = field(default_factory=list)
    top_ips: list = field(default_factory=list)
    error_patterns: list = field(default_factory=list)


def parse_timestamp(text: str) -> Optional[datetime]:
    """Extract and parse a timestamp from a log line."""
    for pattern, fmt in TIMESTAMP_PATTERNS:
        match = re.search(pattern, text)
        if match:
            ts_str = match.group(1)
            try:
                ts = datetime.strptime(ts_str.split(",")[0].split(".")[0], fmt.split(".")[0])
                if ts.year < 2000:
                    ts = ts.replace(year=datetime.now().year)
                return ts
            except ValueError:
                continue
    return None


def parse_json_log(line: str) -> Optional[LogEntry]:
    """Parse a JSON-formatted log line."""
    try:
        data = json.loads(line)
        msg = data.get("msg", data.get("message", data.get("log", "")))
        level = data.get("level", data.get("severity", "INFO")).upper()
        ts = None
        for key in ("timestamp", "time", "@timestamp", "ts"):
            if key in data:
                ts = parse_timestamp(str(data[key]))
                if ts:
                    break
        ip = None
        for key in ("ip", "client_ip", "remote_addr", "src"):
            if key in data:
                ip = str(data[key])
                break
        if not ip:
            ip_match = IP_PATTERN.search(json.dumps(data))
            ip = ip_match.group(1) if ip_match else None
        return LogEntry(timestamp=ts, severity=level, message=str(msg)[:200], ip=ip)
    except (json.JSONDecodeError, AttributeError):
        return None


def parse_line(line: str, line_num: int) -> LogEntry:
    """Parse a single log line into a LogEntry."""
    line = line.strip()
    if not line:
        return LogEntry(message="", line_num=line_num)

    # Try JSON first
    if JSON_LOG_PATTERN.match(line):
        entry = parse_json_log(line)
        if entry:
            entry.line_num = line_num
            return entry

    # Standard parsing
    ts = parse_timestamp(line)

    sev_match = SEVERITY_PATTERN.search(line)
    severity = sev_match.group(1).upper() if sev_match else "INFO"
    # Normalize
    severity = {"WARN": "WARNING", "ERR": "ERROR"}.get(severity, severity)

    ip_match = IP_PATTERN.search(line)
    ip = ip_match.group(1) if ip_match else None

    # Clean message: remove timestamp and severity prefix
    message = line
    if ts:
        for pattern, _ in TIMESTAMP_PATTERNS:
            message = re.sub(pattern, "", message, count=1)
    message = re.sub(r"^\s*[-–:|\[\]]\s*", "", message)
    message = message.strip()[:200]

    return LogEntry(timestamp=ts, severity=severity, message=message, ip=ip, line_num=line_num)


def normalize_message(msg: str) -> str:
    """Normalize a log message for pattern grouping.

    Replaces variable parts (IPs, numbers, UUIDs, hex strings) with placeholders
    so similar messages get grouped together.
    """
    normalized = IP_PATTERN.sub("<IP>", msg)
    normalized = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<UUID>", normalized, flags=re.I)
    normalized = re.sub(r"\b0x[0-9a-f]+\b", "<HEX>", normalized, flags=re.I)
    normalized = re.sub(r"\b\d{4,}\b", "<NUM>", normalized)
    normalized = re.sub(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+\b", "<IP:PORT>", normalized)
    return normalized


def analyze_logs(
    files: list[str],
    level_filter: Optional[str] = None,
    time_from: Optional[datetime] = None,
    time_to: Optional[datetime] = None,
    pattern_filter: Optional[str] = None,
    ip_filter: Optional[str] = None,
    top_n: int = 10,
) -> AnalysisResult:
    """Analyze one or more log files and return structured results."""
    result = AnalysisResult(files=files)
    pattern_re = re.compile(pattern_filter, re.IGNORECASE) if pattern_filter else None
    min_severity = SEVERITY_LEVELS.get(level_filter.upper(), 0) if level_filter else 0
    message_counter = Counter()
    ip_counter = Counter()
    error_message_counter = Counter()
    timestamps = []

    for filepath in files:
        source = sys.stdin if filepath == "-" else open(filepath, "r", errors="replace")
        try:
            for line_num, raw_line in enumerate(source, 1):
                result.total_lines += 1
                entry = parse_line(raw_line, line_num)

                # Apply filters
                if SEVERITY_LEVELS.get(entry.severity, 1) < min_severity:
                    continue
                if pattern_re and not pattern_re.search(raw_line):
                    continue
                if ip_filter and entry.ip != ip_filter:
                    continue
                if entry.timestamp:
                    if time_from and entry.timestamp < time_from:
                        continue
                    if time_to and entry.timestamp > time_to:
                        continue

                result.parsed_lines += 1
                result.severity_counts[entry.severity] += 1

                if entry.severity in ("ERROR", "CRITICAL", "FATAL"):
                    result.errors += 1

                if entry.timestamp:
                    timestamps.append(entry.timestamp)
                    hour_key = entry.timestamp.strftime("%Y-%m-%d %H:00")
                    result.hourly_counts[hour_key]["total"] += 1
                    if entry.severity in ("ERROR", "CRITICAL", "FATAL"):
                        result.hourly_counts[hour_key]["errors"] += 1

                if entry.ip:
                    ip_counter[entry.ip] += 1

                if entry.message:
                    message_counter[entry.message] += 1
                    if entry.severity in ("ERROR", "CRITICAL", "FATAL"):
                        norm = normalize_message(entry.message)
                        error_message_counter[norm] += 1
        finally:
            if source is not sys.stdin:
                source.close()

    # Compute time range
    if timestamps:
        result.time_range = (min(timestamps), max(timestamps))

    result.top_messages = message_counter.most_common(top_n)
    result.top_ips = ip_counter.most_common(top_n)
    result.error_patterns = error_message_counter.most_common(top_n)

    return result


def format_text(result: AnalysisResult) -> str:
    """Format results as a human-readable text report."""
    lines = []
    w = 56
    lines.append("╔" + "═" * w + "╗")
    lines.append("║" + " LOG SENTINEL REPORT ".center(w) + "║")
    lines.append("╠" + "═" * w + "╣")

    lines.append(f"║  Files analyzed: {len(result.files):<36}║")
    lines.append(f"║  Total lines:    {result.total_lines:<36,}║")
    lines.append(f"║  Parsed lines:   {result.parsed_lines:<36,}║")

    if result.time_range[0]:
        tr = f"{result.time_range[0]:%Y-%m-%d %H:%M} → {result.time_range[1]:%Y-%m-%d %H:%M}"
        lines.append(f"║  Time range:     {tr:<36}║")

    err_rate = (result.errors / result.parsed_lines * 100) if result.parsed_lines else 0
    lines.append(f"║  Error rate:     {err_rate:.1f}% ({result.errors:,} errors){' ' * max(0, 20 - len(f'{err_rate:.1f}% ({result.errors:,} errors)'))}║")

    lines.append("╠" + "═" * w + "╣")
    lines.append("║  SEVERITY BREAKDOWN" + " " * (w - 21) + "║")
    for sev in ("CRITICAL", "FATAL", "ERROR", "WARNING", "INFO", "DEBUG"):
        count = result.severity_counts.get(sev, 0)
        if count == 0:
            continue
        pct = count / result.parsed_lines * 100 if result.parsed_lines else 0
        bar = "█" * int(pct / 2)
        entry = f"  {sev:<9} {count:>7,} ({pct:5.1f}%) {bar}"
        lines.append(f"║{entry:<{w}}║")

    if result.error_patterns:
        lines.append("╠" + "═" * w + "╣")
        lines.append("║  TOP ERROR PATTERNS" + " " * (w - 21) + "║")
        for i, (msg, count) in enumerate(result.error_patterns[:5], 1):
            truncated = msg[:42] + "…" if len(msg) > 42 else msg
            entry = f"  {i}. {truncated:<44} (x{count})"
            lines.append(f"║{entry:<{w}}║")

    if result.top_ips:
        lines.append("╠" + "═" * w + "╣")
        lines.append("║  TOP IP ADDRESSES" + " " * (w - 21) + "║")
        for i, (ip, count) in enumerate(result.top_ips[:5], 1):
            entry = f"  {i}. {ip:<20} {count:>6,} hits"
            lines.append(f"║{entry:<{w}}║")

    lines.append("╚" + "═" * w + "╝")
    return "\n".join(lines)


def format_markdown(result: AnalysisResult) -> str:
    """Format results as a Markdown report."""
    lines = ["# 📊 Log Sentinel Report", ""]

    lines.append(f"- **Files analyzed:** {len(result.files)}")
    lines.append(f"- **Total lines:** {result.total_lines:,}")
    lines.append(f"- **Parsed lines:** {result.parsed_lines:,}")
    if result.time_range[0]:
        lines.append(f"- **Time range:** {result.time_range[0]:%Y-%m-%d %H:%M} → {result.time_range[1]:%Y-%m-%d %H:%M}")
    err_rate = (result.errors / result.parsed_lines * 100) if result.parsed_lines else 0
    lines.append(f"- **Error rate:** {err_rate:.1f}% ({result.errors:,} errors)")
    lines.append("")

    lines.append("## Severity Breakdown")
    lines.append("")
    lines.append("| Level | Count | Percentage |")
    lines.append("|-------|------:|----------:|")
    for sev in ("CRITICAL", "FATAL", "ERROR", "WARNING", "INFO", "DEBUG"):
        count = result.severity_counts.get(sev, 0)
        if count:
            pct = count / result.parsed_lines * 100 if result.parsed_lines else 0
            lines.append(f"| {sev} | {count:,} | {pct:.1f}% |")

    if result.error_patterns:
        lines.append("")
        lines.append("## Top Error Patterns")
        lines.append("")
        for i, (msg, count) in enumerate(result.error_patterns, 1):
            lines.append(f"{i}. `{msg}` (×{count})")

    if result.top_ips:
        lines.append("")
        lines.append("## Top IP Addresses")
        lines.append("")
        lines.append("| # | IP Address | Hits |")
        lines.append("|---|-----------|-----:|")
        for i, (ip, count) in enumerate(result.top_ips, 1):
            lines.append(f"| {i} | {ip} | {count:,} |")

    return "\n".join(lines)


def parse_args():
    parser = argparse.ArgumentParser(
        prog="log-sentinel",
        description="A lightweight CLI log analyzer with pattern detection and timeline analysis.",
    )
    parser.add_argument("files", nargs="*", default=["-"], help="Log files to analyze (use - for stdin)")
    parser.add_argument("--level", "-l", help="Minimum severity level (DEBUG, INFO, WARNING, ERROR, CRITICAL)")
    parser.add_argument("--from", dest="time_from", help="Start time filter (YYYY-MM-DD or YYYY-MM-DD HH:MM)")
    parser.add_argument("--to", dest="time_to", help="End time filter (YYYY-MM-DD or YYYY-MM-DD HH:MM)")
    parser.add_argument("--pattern", "-p", help="Regex pattern to filter lines")
    parser.add_argument("--ip", help="Filter by IP address")
    parser.add_argument("--top", "-n", type=int, default=10, help="Number of top entries to show (default: 10)")
    parser.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text", help="Output format")
    parser.add_argument("--output", "-o", help="Output file path")
    return parser.parse_args()


def parse_time_arg(time_str: str) -> datetime:
    """Parse a time argument in common formats."""
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(time_str, fmt)
        except ValueError:
            continue
    raise ValueError(f"Cannot parse time: {time_str}")


def main():
    args = parse_args()

    time_from = parse_time_arg(args.time_from) if args.time_from else None
    time_to = parse_time_arg(args.time_to) if args.time_to else None
    if time_to and time_to.hour == 0 and time_to.minute == 0:
        time_to = time_to.replace(hour=23, minute=59, second=59)

    result = analyze_logs(
        files=args.files,
        level_filter=args.level,
        time_from=time_from,
        time_to=time_to,
        pattern_filter=args.pattern,
        ip_filter=args.ip,
        top_n=args.top,
    )

    if args.format == "json":
        output = json.dumps({
            "files": result.files,
            "total_lines": result.total_lines,
            "parsed_lines": result.parsed_lines,
            "errors": result.errors,
            "error_rate": round(result.errors / result.parsed_lines * 100, 2) if result.parsed_lines else 0,
            "time_range": {
                "start": result.time_range[0].isoformat() if result.time_range[0] else None,
                "end": result.time_range[1].isoformat() if result.time_range[1] else None,
            },
            "severity_counts": dict(result.severity_counts),
            "top_messages": [{"message": m, "count": c} for m, c in result.top_messages],
            "top_ips": [{"ip": ip, "count": c} for ip, c in result.top_ips],
            "error_patterns": [{"pattern": p, "count": c} for p, c in result.error_patterns],
        }, indent=2, default=str)
    elif args.format == "markdown":
        output = format_markdown(result)
    else:
        output = format_text(result)

    if args.output:
        Path(args.output).write_text(output)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(output)


if __name__ == "__main__":
    main()
