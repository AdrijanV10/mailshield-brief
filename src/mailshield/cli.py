"""Command line: scan, parse-reports and brief.

Exit codes: 0 completed, 1 nothing usable to report, 2 usage error.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from mailshield import __version__
from mailshield.parser import load_reports, summarize
from mailshield.report import Document, build_brief, build_summary, render_html, render_markdown
from mailshield.scanner import (
    DEFAULT_NAMESERVERS,
    DEFAULT_TIMEOUT,
    NOT_FOUND,
    UNKNOWN,
    ScanResult,
    load_domains,
    normalize_domain,
    scan_domain,
)


class UsageError(Exception):
    """The command cannot run as given."""


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # Windows consoles may not default to UTF-8
            stream.reconfigure(encoding="utf-8", errors="replace")
    # checkdmarc logs each DNS retry; results already say when a lookup failed.
    logging.getLogger("checkdmarc").setLevel(logging.CRITICAL)

    args = _build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (UsageError, OSError, UnicodeDecodeError) as error:
        _say(f"error: {error}")
        return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailshield",
        description="Passive SPF/DMARC checks and DMARC report summaries.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    dns_options = argparse.ArgumentParser(add_help=False)
    dns_options.add_argument(
        "--nameserver",
        action="append",
        metavar="IP",
        help='DNS server to use; repeatable, or "system" (default: 1.1.1.1 and 8.8.8.8)',
    )
    dns_options.add_argument("--timeout", type=float, metavar="SECONDS", help="DNS timeout")

    scan = commands.add_parser("scan", parents=[dns_options], help="check one or more domains")
    scan.add_argument("domain", nargs="?")
    scan.add_argument("--file", type=Path, help="CSV or TXT list of domains")
    scan.add_argument("--format", choices=("table", "json"), default="table")
    scan.add_argument("--output", type=Path, help="write to this file instead of the screen")
    scan.set_defaults(run=_scan)

    reports = commands.add_parser("parse-reports", help="summarize DMARC aggregate reports")
    reports.add_argument("paths", nargs="+", type=Path, metavar="PATH", help="file or folder")
    reports.add_argument("--domain", help="only include reports for this domain")
    reports.add_argument("--month", metavar="YYYY-MM", help="only include reports from this month")
    reports.add_argument("--format", choices=("md", "html", "json"), default="md")
    reports.add_argument("--output", type=Path, help="write to this file instead of the screen")
    reports.set_defaults(run=_parse_reports)

    brief = commands.add_parser("brief", parents=[dns_options], help="create a Prospect Brief")
    brief.add_argument("domain", nargs="?")
    brief.add_argument("--from-scan", type=Path, help="use saved `scan --format json` output")
    brief.add_argument("--format", choices=("md", "html"), default="md")
    brief.add_argument("--output", type=Path, help="write to this file instead of the screen")
    brief.set_defaults(run=_brief)
    return parser


# --- Commands ---------------------------------------------------------------


def _scan(args: argparse.Namespace) -> int:
    if bool(args.domain) == bool(args.file):
        raise UsageError("give either a domain or --file")
    if args.file:
        domains, problems = load_domains(args.file)
        for problem in problems:
            _say(f"skipped {problem}")
    else:
        domains = [_domain(args.domain)]

    options = _dns_settings(args)
    results = []
    for number, domain in enumerate(domains, 1):
        if len(domains) > 1:
            _say(f"[{number}/{len(domains)}] {domain}")
        results.append(scan_domain(domain, **options))

    if args.format == "json":
        text = json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False) + "\n"
    else:
        text = _scan_table(results)
    _write(text, args.output)
    return 0 if any(r.status not in (UNKNOWN, NOT_FOUND) for r in results) else 1


def _parse_reports(args: argparse.Namespace) -> int:
    if args.month and not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", args.month):
        raise UsageError("--month must look like 2026-11")
    domain = _domain(args.domain) if args.domain else None

    reports, problems = load_reports(args.paths)
    for problem in problems:
        _say(f"warning: {problem}")
    summary = summarize(reports, domain=domain, month=args.month)
    if summary is None:
        _say("no matching DMARC reports found")
        return 1

    if args.format == "json":
        text = json.dumps(summary.to_dict(), indent=2, ensure_ascii=False) + "\n"
    else:
        if len(summary.domains) > 1:  # one client's data must not end up in another's summary
            raise UsageError(
                f"reports cover several domains ({', '.join(summary.domains)}); "
                "choose one with --domain"
            )
        text = _render(build_summary(summary, **_sender()), args.format)
    _write(text, args.output)
    return 0


def _brief(args: argparse.Namespace) -> int:
    if not args.domain and not args.from_scan:
        raise UsageError("give a domain or --from-scan")
    domain = _domain(args.domain) if args.domain else None
    if args.from_scan:
        result = _saved_result(args.from_scan, domain)
    else:
        result = scan_domain(domain, **_dns_settings(args))
    try:
        document = build_brief(result, **_sender())
    except ValueError as error:
        _say(str(error))
        return 1
    _write(_render(document, args.format), args.output)
    return 0


# --- Helpers ----------------------------------------------------------------


def _say(message: str) -> None:
    print(message, file=sys.stderr)


def _domain(value: str) -> str:
    try:
        return normalize_domain(value)
    except ValueError as error:
        raise UsageError(str(error)) from error


def _dns_settings(args: argparse.Namespace) -> dict:
    values = args.nameserver or [
        v.strip() for v in os.environ.get("MAILSHIELD_NAMESERVERS", "").split(",") if v.strip()
    ]
    nameservers: list[str] | None = values or list(DEFAULT_NAMESERVERS)
    if values == ["system"]:
        nameservers = None
    else:
        for value in nameservers:
            try:
                ipaddress.ip_address(value)
            except ValueError as error:
                raise UsageError(f"DNS server must be an IP address or 'system': {value}") from error

    timeout = args.timeout
    if timeout is None:
        raw = os.environ.get("MAILSHIELD_DNS_TIMEOUT", "").strip()
        try:
            timeout = float(raw) if raw else DEFAULT_TIMEOUT
        except ValueError as error:
            raise UsageError(f"MAILSHIELD_DNS_TIMEOUT is not a number: {raw}") from error
    if not 0 < timeout <= 60:
        raise UsageError("the DNS timeout must be between 0 and 60 seconds")
    return {"nameservers": nameservers, "timeout": timeout}


def _sender() -> dict[str, str]:
    return {
        "sender": os.environ.get("MAILSHIELD_SENDER_NAME", "").strip(),
        "contact": os.environ.get("MAILSHIELD_SENDER_CONTACT", "").strip(),
    }


def _saved_result(path: Path, domain: str | None) -> ScanResult:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        results = [ScanResult.from_dict(d) for d in (data if isinstance(data, list) else [data])]
    except ValueError as error:
        raise UsageError(f"{path}: {error}") from error
    if domain:
        results = [r for r in results if r.domain == domain]
    if not results:
        raise UsageError(f"{path} has no result for {domain or 'any domain'}")
    if len(results) > 1:
        raise UsageError(f"{path} has {len(results)} results; name the domain you want")
    return results[0]


def _scan_table(results: list[ScanResult]) -> str:
    lines = []
    for result in results:
        lines.append(f"{result.domain}: {result.status.upper().replace('_', ' ')}")
        for finding in result.findings:
            lines.append(f"  [{finding.status:<7}] {finding.check}: {finding.title}")
            lines.append(f"            {finding.detail}")
            if finding.remediation:
                lines.append(f"            Fix: {finding.remediation}")
        lines += [f"  note: {note}" for note in result.notes]
        lines.append("")
    return "\n".join(lines)


def _render(document: Document, style: str) -> str:
    return render_html(document) if style == "html" else render_markdown(document)


def _write(text: str, output: Path | None) -> None:
    if output is None:
        sys.stdout.write(text)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text, encoding="utf-8", newline="\n")
    _say(f"wrote {output}")


if __name__ == "__main__":
    sys.exit(main())
