"""Read DMARC aggregate (RUA) reports and total them by sending IP address.

Reports arrive from outside, so files are treated as untrusted: DTDs are
refused, decompressed size is capped, and archives are never extracted to disk.
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

MAX_XML_BYTES = 50 * 1024 * 1024  # per file, after decompression
MAX_ZIP_ENTRIES = 100
REPORT_SUFFIXES = (".xml", ".gz", ".zip")


class ReportError(ValueError):
    """The file is not a DMARC aggregate report we can use."""


@dataclass
class Row:
    source_ip: str
    count: int
    disposition: str
    dkim_aligned: bool
    spf_aligned: bool
    header_from: str
    # Domains that passed raw DKIM/SPF, whether or not they match the From domain.
    authenticated_as: list[str] = field(default_factory=list)

    @property
    def dmarc_pass(self) -> bool:
        return self.dkim_aligned or self.spf_aligned


@dataclass
class Report:
    org_name: str
    report_id: str
    domain: str
    begin: datetime
    end: datetime
    policy: dict[str, str]
    rows: list[Row]
    skipped_rows: int = 0


@dataclass
class Source:
    ip: str
    count: int = 0
    passed: int = 0
    dkim_aligned: int = 0
    spf_aligned: int = 0
    dispositions: Counter[str] = field(default_factory=Counter)
    header_from: Counter[str] = field(default_factory=Counter)
    authenticated_as: Counter[str] = field(default_factory=Counter)
    failed_as: Counter[str] = field(default_factory=Counter)  # same, DMARC failures only

    @property
    def failed(self) -> int:
        return self.count - self.passed


@dataclass
class Summary:
    domains: list[str]
    begin: datetime
    end: datetime
    reporters: list[str]
    report_count: int
    policy: dict[str, str]  # as published in the most recent report
    sources: list[Source]  # most messages first

    @property
    def total(self) -> int:
        return sum(s.count for s in self.sources)

    @property
    def passed(self) -> int:
        return sum(s.passed for s in self.sources)

    @property
    def failed(self) -> int:
        return self.total - self.passed

    def disposition(self, name: str) -> int:
        return sum(s.dispositions[name] for s in self.sources)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domains": self.domains,
            "begin": self.begin.isoformat(),
            "end": self.end.isoformat(),
            "reporters": self.reporters,
            "report_count": self.report_count,
            "policy": self.policy,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "sources": [
                {
                    "ip": s.ip,
                    "count": s.count,
                    "passed": s.passed,
                    "failed": s.failed,
                    "dkim_aligned": s.dkim_aligned,
                    "spf_aligned": s.spf_aligned,
                    "dispositions": dict(s.dispositions),
                    "header_from": dict(s.header_from),
                    "authenticated_as": dict(s.authenticated_as),
                    "failed_as": dict(s.failed_as),
                }
                for s in self.sources
            ],
        }


# --- Loading files ----------------------------------------------------------


def load_reports(paths: Iterable[str | Path]) -> tuple[list[Report], list[str]]:
    """Load every report in the given files and folders.

    Returns (reports, problems). A bad file is described in problems and does
    not stop the others. A report supplied twice is counted once.
    """
    reports: dict[tuple[str, str, str, datetime], Report] = {}
    problems: list[str] = []
    for path in _report_files(paths, problems):
        try:
            for name, xml in _read_xml(path):
                try:
                    report = parse_report(xml)
                except ReportError as error:  # keep going with the rest of a zip
                    problems.append(f"{name}: {error}")
                    continue
                if report.skipped_rows:
                    problems.append(f"{name}: skipped {report.skipped_rows} unreadable row(s)")
                key = (report.org_name, report.report_id, report.domain, report.begin)
                if key in reports:
                    problems.append(f"{name}: duplicate of report {report.report_id}, ignored")
                else:
                    reports[key] = report
        except (
            ReportError,
            OSError,
            EOFError,
            zlib.error,
            zipfile.BadZipFile,
            RuntimeError,  # password-protected zip, or unsupported compression
        ) as error:
            problems.append(f"{path}: {error}")
    return list(reports.values()), problems


def _report_files(paths: Iterable[str | Path], problems: list[str]) -> Iterator[Path]:
    for path in map(Path, paths):
        if path.is_dir():
            found = sorted(
                p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in REPORT_SUFFIXES
            )
            if not found:
                problems.append(f"{path}: no .xml, .xml.gz or .zip files found")
            yield from found
        else:
            yield path


def _read_xml(path: Path) -> Iterator[tuple[str, bytes]]:
    """Yield (display name, XML bytes), going by file content, not extension."""
    with path.open("rb") as file:
        magic = file.read(4)
        file.seek(0)
        if magic.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=file) as stream:
                yield str(path), _read_capped(stream)
        elif magic.startswith(b"PK"):
            with zipfile.ZipFile(file) as archive:
                entries = [i for i in archive.infolist() if i.filename.lower().endswith(".xml")]
                if not entries:
                    raise ReportError("the zip contains no .xml file")
                if len(entries) > MAX_ZIP_ENTRIES:
                    raise ReportError(f"the zip has more than {MAX_ZIP_ENTRIES} reports")
                for entry in entries:
                    with archive.open(entry) as stream:
                        yield f"{path}:{entry.filename}", _read_capped(stream)
        else:
            yield str(path), _read_capped(file)


def _read_capped(stream: Any) -> bytes:
    data = stream.read(MAX_XML_BYTES + 1)
    if len(data) > MAX_XML_BYTES:
        raise ReportError(f"larger than the {MAX_XML_BYTES // 1024 // 1024} MB limit")
    return data


# --- Parsing one report -----------------------------------------------------


class _NoDoctype(ET.TreeBuilder):
    """Refuse DTDs, which are the route to entity-expansion attacks."""

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ReportError("contains a DTD, which DMARC reports never need")


def parse_report(xml: bytes) -> Report:
    try:
        parser = ET.XMLParser(target=_NoDoctype())
        root = ET.parse(io.BytesIO(xml), parser).getroot()
    except ET.ParseError as error:
        raise ReportError(f"not valid XML ({error})") from error
    except (LookupError, ValueError) as error:
        if isinstance(error, ReportError):
            raise
        raise ReportError(f"unreadable XML encoding ({error})") from error

    # Some reporters use an XML namespace and some do not, so drop it.
    for element in root.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    if root.tag != "feedback":
        raise ReportError(f"not a DMARC aggregate report (found <{root.tag}>)")

    domain = _text(root, "policy_published/domain").lower().rstrip(".")
    if not domain:
        raise ReportError("the report does not name a domain")
    policy = {
        tag: value
        for tag in ("p", "sp", "adkim", "aspf", "pct", "testing")
        if (value := _text(root, f"policy_published/{tag}"))
    }

    rows: list[Row] = []
    skipped = 0
    for record in root.findall("record"):
        try:
            rows.append(_parse_row(record))
        except ValueError:
            skipped += 1
    return Report(
        org_name=_text(root, "report_metadata/org_name") or "Unknown reporter",
        report_id=_text(root, "report_metadata/report_id"),
        domain=domain,
        begin=_timestamp(root, "begin"),
        end=_timestamp(root, "end"),
        policy=policy,
        rows=rows,
        skipped_rows=skipped,
    )


def _parse_row(record: ET.Element) -> Row:
    count = int(_text(record, "row/count"))
    if count < 0:
        raise ValueError("negative count")
    authenticated = []
    for method in ("dkim", "spf"):
        for result in record.findall(f"auth_results/{method}"):
            domain = _text(result, "domain").lower()
            if domain and _text(result, "result").lower() == "pass":
                label = f"{domain} ({method.upper()})"
                if label not in authenticated:
                    authenticated.append(label)
    return Row(
        source_ip=str(ipaddress.ip_address(_text(record, "row/source_ip"))),
        count=count,
        disposition=_text(record, "row/policy_evaluated/disposition").lower() or "none",
        dkim_aligned=_text(record, "row/policy_evaluated/dkim").lower() == "pass",
        spf_aligned=_text(record, "row/policy_evaluated/spf").lower() == "pass",
        header_from=_text(record, "identifiers/header_from").lower(),
        authenticated_as=authenticated,
    )


def _text(element: ET.Element, path: str) -> str:
    return (element.findtext(path) or "").strip()


def _timestamp(root: ET.Element, name: str) -> datetime:
    value = _text(root, f"report_metadata/date_range/{name}")
    try:
        return datetime.fromtimestamp(int(value), timezone.utc)
    except (ValueError, OverflowError, OSError) as error:
        raise ReportError(f"invalid report {name} date: {value!r}") from error


# --- Totals -----------------------------------------------------------------


def summarize(
    reports: Iterable[Report], *, domain: str | None = None, month: str | None = None
) -> Summary | None:
    """Total reports by source IP. Returns None if nothing matches.

    month is "YYYY-MM" and is compared with each report's start date in UTC.
    """
    chosen = [
        r
        for r in reports
        if (domain is None or r.domain == domain)
        and (month is None or r.begin.strftime("%Y-%m") == month)
    ]
    if not chosen:
        return None

    sources: dict[str, Source] = {}
    for report in chosen:
        for row in report.rows:
            source = sources.setdefault(row.source_ip, Source(row.source_ip))
            source.count += row.count
            source.passed += row.count if row.dmarc_pass else 0
            source.dkim_aligned += row.count if row.dkim_aligned else 0
            source.spf_aligned += row.count if row.spf_aligned else 0
            source.dispositions[row.disposition] += row.count
            if row.header_from:
                source.header_from[row.header_from] += row.count
            for label in row.authenticated_as:
                source.authenticated_as[label] += row.count
                if not row.dmarc_pass:
                    source.failed_as[label] += row.count

    return Summary(
        domains=sorted({r.domain for r in chosen}),
        begin=min(r.begin for r in chosen),
        end=max(r.end for r in chosen),
        reporters=sorted({r.org_name for r in chosen}),
        report_count=len(chosen),
        policy=max(chosen, key=lambda r: r.end).policy,
        sources=sorted(sources.values(), key=lambda s: (-s.count, s.ip)),
    )
