"""Run with python3 -m aidid_security --help from the repository root."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

from . import __version__, auth, headers, integrity, nmap_report, pcap, report
from .common import read_bytes, MAX_INPUT_BYTES


def positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AiDiD offline security research toolkit")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("auth-triage", "Review normalized authentication JSONL"),
                            ("ssh-triage", "Review ISO-timestamped OpenSSH logs")):
        auth_parser = commands.add_parser(name, help=help_text)
        auth_parser.add_argument("input")
        auth_parser.add_argument("--threshold", type=positive, default=5)
        auth_parser.add_argument("--window-seconds", type=positive, default=300)
    for name, help_text in (("nmap-report", "Summarize saved Nmap XML"),
                            ("pcap-summary", "Summarize saved classic Ethernet/IPv4 PCAP")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("input")
    header_parser = commands.add_parser("headers-review", help="Review one saved HTTP header block")
    header_parser.add_argument("input")
    header_parser.add_argument("--scheme", choices=("http", "https"), required=True)
    snap = commands.add_parser("integrity-snapshot", help="Print a local directory SHA-256 baseline")
    snap.add_argument("directory")
    comp = commands.add_parser("integrity-compare", help="Compare a directory to a saved baseline")
    comp.add_argument("directory")
    comp.add_argument("baseline")
    diff = commands.add_parser("nmap-diff", help="Compare two completed saved Nmap XML scans")
    diff.add_argument("before")
    diff.add_argument("after")
    for subparser in commands.choices.values():
        subparser.add_argument("--format", choices=("json", "markdown", "html"), default="json")
    commands.add_parser("start", help="Guided plain-language menu with practice examples")
    args = parser.parse_args(argv)
    if args.command == "start":
        from .guide import run
        return run(main)
    evidence = []

    def load(path, binary=False, limit=MAX_INPUT_BYTES):
        data = read_bytes(path, limit)
        evidence.append({"file_name": Path(path).name, "sha256": hashlib.sha256(data).hexdigest()})
        return data if binary else data.decode("utf-8-sig")

    try:
        if args.command == "auth-triage":
            result = auth.analyze(load(args.input), args.threshold, args.window_seconds)
        elif args.command == "ssh-triage":
            result = auth.analyze_ssh(load(args.input), args.threshold, args.window_seconds)
        elif args.command == "nmap-report":
            result = nmap_report.analyze(load(args.input, binary=True))
        elif args.command == "nmap-diff":
            result = nmap_report.compare(load(args.before, binary=True), load(args.after, binary=True))
        elif args.command == "pcap-summary":
            result = pcap.analyze(load(args.input, binary=True, limit=64 * 1024 * 1024))
        elif args.command == "headers-review":
            result = headers.analyze(load(args.input), args.scheme)
        elif args.command == "integrity-snapshot":
            result = integrity.snapshot(args.directory)
        else:
            result = integrity.compare(args.directory, json.loads(load(args.baseline)))
        if evidence:
            result["input_evidence"] = evidence
        if args.command == "integrity-snapshot" and args.format != "json":
            raise ValueError("integrity snapshots require JSON so they can be compared later")
        if args.format == "html":
            print(report.html_report(result))
        elif args.format == "markdown":
            print(report.markdown(result))
        else:
            print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
    except (OSError, ValueError, UnicodeError, OverflowError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
