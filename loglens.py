#!/usr/bin/env python3
"""Offline log triage. Reports only fixed categories and aggregate values."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import errno
import json
import os
import re
import stat
import sys
from typing import BinaryIO

VERSION = "0.1.0"
DEFAULT_MAX = 64 * 1024
HARD_MAX = 1024 * 1024
MAX_JSON_DEPTH = 64
SEVERITIES = ("trace", "debug", "info", "warning", "error", "fatal", "unknown")
LEVELS = {
    "trace": "trace", "debug": "debug", "info": "info", "information": "info",
    "notice": "info", "warn": "warning", "warning": "warning",
    "err": "error", "error": "error", "critical": "fatal", "crit": "fatal",
    "fatal": "fatal", "panic": "fatal", "alert": "fatal", "emergency": "fatal",
}
_TS = r"\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:[Zz]|[+-]\d{2}:\d{2})"
TIME_FULL = re.compile(rf"^{_TS}$")
TIME_PREFIX = re.compile(rf"^{_TS}(?=\s|$)")
LEVEL_PREFIX = re.compile(
    r"^\s*(?:\[(?P<bracket>[A-Za-z]+)\]|(?P<bare>[A-Za-z]+)(?=\s|:|$))"
    r"(?:\s|:|$)", re.ASCII
)
# Fixed output labels: Never include a substring, identifier, or hash of the raw log.
SIGNATURES = (
    ("connection_refused", re.compile(r"\b(?:connectionrefusederror|connection refused|econnrefused)\b", re.I)),
    ("timeout", re.compile(r"\b(?:timeouterror|timed out|timeout|etimedout|deadline exceeded)\b", re.I)),
    ("dns_failure", re.compile(r"\b(?:name or service not known|temporary failure in name resolution|enotfound|dns failure)\b", re.I)),
    ("authentication", re.compile(r"\b(?:authentication failed|unauthorized|invalid credentials|invalid token)\b", re.I)),
    ("permission_denied", re.compile(r"\b(?:permissionerror|permission denied|access denied|eacces|eperm)\b", re.I)),
    ("missing_file", re.compile(r"\b(?:filenotfounderror|no such file or directory|enoent)\b", re.I)),
    ("disk_full", re.compile(r"\b(?:no space left on device|disk full|enospc)\b", re.I)),
    ("memory_pressure", re.compile(r"\b(?:memoryerror|out of memory|enomem|oom-killed)\b", re.I)),
    ("rate_limited", re.compile(r"\b(?:rate limited|rate limit exceeded|too many requests)\b", re.I)),
    ("invalid_data", re.compile(r"\b(?:jsondecodeerror|invalid json|malformed json|validationerror|validation failed)\b", re.I)),
    ("database_locked", re.compile(r"\b(?:database is locked|database locked|sqlite_busy)\b", re.I)),
    ("dependency_missing", re.compile(r"\b(?:modulenotfounderror|importerror|cannot find module|no module named)\b", re.I)),
)
SIGNATURE_LABELS = frozenset(name for name, _ in SIGNATURES) | {"unclassified"}


def normalize_level(value):
    return LEVELS.get(value.strip().casefold(), "unknown") if isinstance(value, str) else "unknown"


def parse_time(value):
    if not isinstance(value, str) or not TIME_FULL.fullmatch(value):
        return None
    try:
        # fromisoformat may normalize an out-of-range offset minute (e.g.
        # +00:99) instead of rejecting it. Validate the explicit HH:MM first.
        if value[-1] not in "Zz" and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
            return None
        # Python 3.9 fromisoformat only accepts 3 or 6 fractional digits.
        # TIME_FULL already validated the entire timestamp; the final zone
        # lookahead limits this replacement to the fractional seconds.
        value = re.sub(r"\.(\d{1,6})(?=[Zz]$|[+-]\d{2}:\d{2}$)",
                       lambda match: "." + match.group(1).ljust(6, "0"), value)
        stamp = datetime.fromisoformat(value.replace("z", "Z").replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            return None
        return stamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def iso_utc(stamp):
    return stamp.isoformat(timespec="microseconds").replace("+00:00", "Z") if stamp else None


def first_present(obj, keys):
    for key in keys:
        if key in obj:
            return obj[key]
    return None


def reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError("nonstandard JSON constant")


def json_depth_ok(line):
    """Independent nesting cap; ignore braces/brackets inside quoted strings."""
    depth = 0
    in_string = False
    escaped = False
    for ch in line:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                return False
        elif ch in "}]":
            depth -= 1
    return True


def parse_record(line):
    """Return (kind, severity, timestamp, transient text). No raw values leave report."""
    line = line.strip()
    possible_text = LEVEL_PREFIX.match(line)
    known_bracket_level = (
        possible_text and possible_text.group("bracket")
        and normalize_level(possible_text.group("bracket")) != "unknown"
    )
    if line.startswith("{") or (line.startswith("[") and not known_bracket_level):
        if not json_depth_ok(line):
            return "malformed_json", "unknown", None, ""
        try:
            # Numeric values are not supported input fields; avoid parsing huge integers.
            obj = json.loads(line, object_pairs_hook=reject_duplicate_keys,
                             parse_constant=reject_constant,
                             parse_int=lambda _: None, parse_float=lambda _: None)
        except (ValueError, RecursionError, OverflowError):
            return "malformed_json", "unknown", None, ""
        if not isinstance(obj, dict):
            return "malformed_json", "unknown", None, ""
        level = normalize_level(first_present(obj, ("level", "severity", "loglevel")))
        stamp = parse_time(first_present(obj, ("timestamp", "time", "ts")))
        message = first_present(obj, ("message", "msg", "error"))
        return "json", level, stamp, message if isinstance(message, str) else ""

    match = TIME_PREFIX.match(line)
    stamp = parse_time(match.group()) if match else None
    rest = line[match.end():].lstrip() if match else line
    level_match = LEVEL_PREFIX.match(rest)
    level = normalize_level(level_match.group("bracket") or level_match.group("bare")) if level_match else "unknown"
    # Remove only recognized explicit level prefixes. Unrecognized text is kept transiently.
    if level_match and level != "unknown":
        rest = rest[level_match.end():]
    return "text", level, stamp, rest


def iter_records(stream: BinaryIO, max_bytes: int):
    """Bounded physical-line iteration; discard oversized lines without storing them."""
    if not 1 <= max_bytes <= HARD_MAX:
        raise ValueError("invalid max line size")
    while True:
        line = stream.readline(max_bytes + 1)
        if not line:
            return
        if len(line) > max_bytes:
            while not line.endswith(b"\n"):
                line = stream.readline(max_bytes + 1)
                if not line:
                    break
            yield "oversized", None
            continue
        try:
            text = line.decode("utf-8-sig")
        except UnicodeDecodeError:
            yield "invalid_utf8", None
            continue
        if not text.strip():
            yield "blank", None
        else:
            yield "record", text


def classify(message):
    # First-match priority is documented; at most one fixed signature per line.
    for label, pattern in SIGNATURES:
        if pattern.search(message):
            return label
    return "unclassified"


def analyze(stream: BinaryIO, max_line_bytes: int = DEFAULT_MAX) -> dict:
    kinds = Counter()
    severity = Counter()
    groups = Counter()
    timestamp_known = 0
    min_stamp, max_stamp = None, None
    for outcome, text in iter_records(stream, max_line_bytes):
        if outcome != "record":
            kinds[outcome] += 1
            continue
        assert text is not None
        kind, level, stamp, message = parse_record(text)
        kinds[kind] += 1
        if kind == "malformed_json":
            continue
        severity[level] += 1
        if stamp is not None:
            timestamp_known += 1
            min_stamp = stamp if min_stamp is None else min(min_stamp, stamp)
            max_stamp = stamp if max_stamp is None else max(max_stamp, stamp)
        # Only explicit actionable severity; unknown-level records are counted, not guessed.
        if level in ("warning", "error", "fatal"):
            groups[(classify(message), level)] += 1
    parsed = kinds["json"] + kinds["text"]
    signatures = []
    for label in sorted(SIGNATURE_LABELS):
        breakdown = {level: groups[(label, level)] for level in ("warning", "error", "fatal")}
        count = sum(breakdown.values())
        if count:
            signatures.append({"signature": label, "count": count, "severity": breakdown})
    signatures.sort(key=lambda row: (-row["count"], row["signature"]))
    return {
        "schema_version": 1,
        "physical_lines": sum(kinds.values()),
        "parsed_records": parsed,
        "line_kinds": {key: kinds[key] for key in ("json", "text", "blank", "malformed_json", "invalid_utf8", "oversized")},
        "severity": {level: severity[level] for level in SEVERITIES},
        "timestamp": {"known": timestamp_known, "unknown": parsed - timestamp_known,
                      "first_utc": iso_utc(min_stamp), "last_utc": iso_utc(max_stamp)},
        "actionable_signatures": signatures,
        "max_line_bytes": max_line_bytes,
    }


def text_report(report):
    lines = ["LogLens - offline aggregate report",
             f"Physical lines: {report['physical_lines']}",
             f"Parsed records: {report['parsed_records']}",
             "Line kinds:"]
    lines += [f"  {key}: {value}" for key, value in report["line_kinds"].items()]
    lines += ["Severity:"]
    lines += [f"  {key}: {value}" for key, value in report["severity"].items()]
    ts = report["timestamp"]
    lines += [f"Timestamp coverage: {ts['known']} known / {ts['unknown']} unknown",
              f"UTC range: {ts['first_utc'] or 'unknown'} to {ts['last_utc'] or 'unknown'}",
              "Actionable signatures (warning/error/fatal):"]
    if not report["actionable_signatures"]:
        lines.append("  none detected")
    for row in report["actionable_signatures"]:
        counts = ", ".join(f"{key}={value}" for key, value in row["severity"].items())
        lines.append(f"  {row['signature']}: {row['count']} ({counts})")
    lines += [f"Maximum physical-line bytes: {report['max_line_bytes']}",
              "Only aggregate heuristic categories; review the authorized source before fixing a problem."]
    return "\n".join(lines) + "\n"


class SafeParser(argparse.ArgumentParser):
    def error(self, _message):
        self.print_usage(sys.stderr)
        self.exit(2, "LogLens: invalid arguments (see --help).\n")


def bounded_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid line size") from None
    if not 1 <= number <= HARD_MAX:
        raise argparse.ArgumentTypeError("invalid line size")
    return number


def is_closed_output_pipe(exc, stream):
    if isinstance(exc, BrokenPipeError):
        return True
    # Windows CRT can report a closed pipe as EINVAL. Restrict this case
    # to stdout backed by an actual pipe; unrelated output errors must propagate.
    if os.name == "nt" and exc.errno == errno.EINVAL:
        try:
            return stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode)
        except (OSError, ValueError):
            return False
    return False


def main(argv=None):
    parser = SafeParser(prog="loglens", description="Aggregate redacted logs offline. Never echoes raw log lines.")
    parser.add_argument("input", metavar="FILE", help="Local UTF-8 file, or - for standard input")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--max-line-bytes", type=bounded_int, default=DEFAULT_MAX,
                        help=f"Physical line limit incl. terminator, 1-{HARD_MAX}; default {DEFAULT_MAX}")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    report = None
    try:
        if args.input == "-":
            report = analyze(sys.stdin.buffer, args.max_line_bytes)
        else:
            with open(args.input, "rb") as source:
                report = analyze(source, args.max_line_bytes)
    except (OSError, ValueError):
        print("LogLens: unable to read input.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("LogLens: interrupted.", file=sys.stderr)
        return 130
    try:
        if args.format == "json":
            print(json.dumps(report, indent=2, ensure_ascii=True))
        else:
            sys.stdout.write(text_report(report))
        sys.stdout.flush()
    except OSError as exc:
        if not is_closed_output_pipe(exc, sys.stdout):
            raise
        # Prevent the interpreter from flushing the failed stdout pipe again.
        # The null device is opened only for this output-failure path.
        with open(os.devnull, "wb") as null:
            os.dup2(null.fileno(), sys.stdout.fileno())
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

