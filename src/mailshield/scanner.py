"""Passive SPF and DMARC checks for one domain or a list of domains.

Only DNS questions are asked. Nothing here connects to a mail server.
"""

from __future__ import annotations

import csv
import re
import warnings
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver

with warnings.catch_warnings():
    # Importing dnspython's DSA support prints unrelated deprecation warnings.
    warnings.simplefilter("ignore")
    from checkdmarc.dmarc import (
        DMARCError,
        DMARCRecordNotFound,
        MultipleDMARCRecords,
        parse_dmarc_record,
        query_dmarc_record,
    )
    from checkdmarc.spf import (
        MultipleSPFRTXTRecords,
        SPFError,
        SPFRecordNotFound,
        SPFTooManyDNSLookups,
        SPFTooManyVoidDNSLookups,
        parse_spf_record,
        query_spf_record,
    )
    from checkdmarc.utils import DNSException as CheckDNSException
    from checkdmarc.utils import DNSExceptionNXDOMAIN, get_mx_record_set

PASS = "pass"
WARN = "warn"
FAIL = "fail"
UNKNOWN = "unknown"  # DNS did not give a reliable answer; says nothing about the domain
NOT_FOUND = "not_found"  # the domain itself does not exist

DEFAULT_NAMESERVERS = ("1.1.1.1", "8.8.8.8")
DEFAULT_TIMEOUT = 4.0

_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


@dataclass
class Finding:
    check: str
    status: str
    title: str
    detail: str
    remediation: str = ""


@dataclass
class ScanResult:
    domain: str
    status: str
    scanned_at: str
    records: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanResult:
        try:
            return cls(
                domain=str(data["domain"]),
                status=str(data["status"]),
                scanned_at=str(data["scanned_at"]),
                records=dict(data.get("records") or {}),
                findings=[Finding(**f) for f in data.get("findings") or []],
                notes=[str(n) for n in data.get("notes") or []],
            )
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise ValueError(f"not a MailShield scan result ({error!r})") from error


# --- Domain input -----------------------------------------------------------


def normalize_domain(value: str) -> str:
    """Return a clean domain from a domain name or website address.

    A leading "www." is removed because mail is normally sent from the domain
    itself. Raises ValueError if the value is not a usable domain name.
    """
    text = value.strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = re.split(r"[/?#]", text, maxsplit=1)[0]
    text = re.sub(r":\d+$", "", text).rstrip(".")
    text = text.removeprefix("www.")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError(f"not a valid domain name: {value.strip()!r}") from error
    labels = text.split(".")
    if (
        len(text) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or not all(_LABEL.match(label) for label in labels)
    ):
        raise ValueError(f"not a valid domain name: {value.strip()!r}")
    return text


def load_domains(path: str | Path) -> tuple[list[str], list[str]]:
    """Read domains from a .txt or .csv file.

    Returns (domains, problems). Duplicates are dropped; unusable rows are
    described in problems so they are never skipped silently.
    """
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".csv":
        entries = _csv_entries(text)
    else:
        entries = [
            (number, line.split("#", 1)[0].strip())
            for number, line in enumerate(text.splitlines(), 1)
        ]

    domains: list[str] = []
    problems: list[str] = []
    for number, value in entries:
        if not value:
            continue
        try:
            domain = normalize_domain(value)
        except ValueError as error:
            problems.append(f"line {number}: {error}")
            continue
        if domain not in domains:
            domains.append(domain)
    return domains, problems


def _csv_entries(text: str) -> list[tuple[int, str]]:
    reader = csv.reader(text.splitlines())
    rows = [(reader.line_num, row) for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        return []
    column = 0
    header = [cell.strip().lower() for cell in rows[0][1]]
    if "domain" in header:
        column = header.index("domain")
        rows = rows[1:]
    return [
        (number, row[column].strip() if column < len(row) else "") for number, row in rows
    ]


# --- Scanning ---------------------------------------------------------------


def scan_domains(
    domains: Iterable[str],
    *,
    nameservers: Sequence[str] | None = DEFAULT_NAMESERVERS,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[ScanResult]:
    return [scan_domain(d, nameservers=nameservers, timeout=timeout) for d in domains]


def scan_domain(
    domain: str,
    *,
    nameservers: Sequence[str] | None = DEFAULT_NAMESERVERS,
    timeout: float = DEFAULT_TIMEOUT,
) -> ScanResult:
    """Check one domain. Pass nameservers=None to use the system's DNS."""
    domain = normalize_domain(domain)
    dns_options: dict[str, Any] = {
        "nameservers": list(nameservers) if nameservers else None,
        "timeout": timeout,
        "retries": 1,
    }
    result = ScanResult(
        domain=domain,
        status=UNKNOWN,
        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )

    accepts_mail: bool | None = None
    try:
        mx = get_mx_record_set(domain, **dns_options)
        accepts_mail = bool(mx["hosts"]) and not mx["null_mx"]
        result.records["mx"] = [host["hostname"] for host in mx["hosts"]]
        result.notes += mx["warnings"]
    except DNSExceptionNXDOMAIN:
        result.status = NOT_FOUND
        result.notes.append("The domain was not found in DNS. Check the spelling.")
        return result
    except (CheckDNSException, dns.exception.DNSException, OSError) as error:
        result.notes.append(f"MX lookup did not complete: {error}")

    result.findings += _guarded("SPF", lambda: _check_spf(result, accepts_mail, dns_options))
    result.findings += _guarded("DMARC", lambda: _check_dmarc(result, dns_options))
    result.status = _overall(result.findings)
    return result


def _guarded(check: str, run: Callable[[], list[Finding]]) -> list[Finding]:
    """Turn any unexpected error into "unknown" so one domain can't stop a batch."""
    try:
        return run()
    except Exception as error:  # noqa: BLE001 - deliberately broad, reported to the user
        return [_unknown(check, error)]


def _overall(findings: list[Finding]) -> str:
    statuses = {f.status for f in findings}
    for status in (UNKNOWN, FAIL, WARN):
        if status in statuses:
            return status
    return PASS


def _is_lookup_failure(error: BaseException) -> bool:
    """True if a DNS timeout or server failure is behind a checkdmarc error.

    checkdmarc raises "record not found" for timeouts too, so the original
    exception has to be found in the chain. NXDOMAIN and NoAnswer are real
    answers, not failures.
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, OSError):
            return True
        if isinstance(current, dns.exception.DNSException) and not isinstance(
            current, (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer)
        ):
            return True
        current = current.__cause__ or current.__context__
    return False


def _unknown(check: str, error: BaseException) -> Finding:
    return Finding(
        check,
        UNKNOWN,
        f"{check} could not be checked",
        f"The lookup did not complete, so no conclusion was drawn: {error}",
        "Run the scan again later or with a different DNS server.",
    )


def _check_spf(
    result: ScanResult, accepts_mail: bool | None, dns_options: dict[str, Any]
) -> list[Finding]:
    domain = result.domain
    record: str | None = None
    try:
        query = query_spf_record(domain, **dns_options)
        record = query["record"]
        result.records["spf"] = record
        result.notes += query["warnings"]
        parsed = parse_spf_record(record, domain, **dns_options)
    except SPFError as error:
        if _is_lookup_failure(error):
            return [_unknown("SPF", error)]
        return [_spf_error(error, record, accepts_mail)]

    result.notes += parsed["warnings"]
    ending = parsed["parsed"]["all"]
    if ending == "pass":
        return [_spf_allows_everyone()]
    if ending in ("fail", "softfail"):
        return [
            Finding(
                "SPF",
                PASS,
                "SPF is set up",
                "The domain publishes a valid list of services allowed to send its email.",
            )
        ]
    return [
        Finding(
            "SPF",
            WARN,
            "SPF does not say what to do with unlisted senders",
            "The SPF record is valid, but it gives receivers no instruction about "
            "servers that are not on the list.",
            'Once every legitimate sender is listed, end the record with "~all" or "-all".',
        )
    ]


def _spf_allows_everyone() -> Finding:
    return Finding(
        "SPF",
        FAIL,
        "SPF allows any server to send as this domain",
        'The SPF record ends with "+all", which approves every server on the internet.',
        'List the services that really send mail, then replace "+all" with "~all" or "-all".',
    )


def _spf_error(error: SPFError, record: str | None, accepts_mail: bool | None) -> Finding:
    if record is not None and re.search(r"(^|\s)\+?all(\s|$)", record, re.IGNORECASE):
        return _spf_allows_everyone()
    if isinstance(error, SPFRecordNotFound) and record is None:
        fix = "Publish one SPF record listing every service that sends email for the domain."
        if accepts_mail is False:
            fix = (
                "This domain does not appear to receive email. If it does not send any "
                'either, publish "v=spf1 -all". Otherwise list its sending services.'
            )
        return Finding(
            "SPF",
            FAIL,
            "No SPF record",
            "The domain does not publish which services may send its email.",
            fix,
        )
    if isinstance(error, MultipleSPFRTXTRecords):
        return Finding(
            "SPF",
            FAIL,
            "More than one SPF record",
            "Only one SPF record is allowed. With several, receivers treat SPF as broken.",
            "Merge the records into a single SPF record.",
        )
    if isinstance(error, (SPFTooManyDNSLookups, SPFTooManyVoidDNSLookups)):
        return Finding(
            "SPF",
            FAIL,
            "SPF needs too many DNS lookups",
            f"Receivers may stop and treat SPF as broken. {error}",
            "Remove services no longer in use and simplify the remaining includes.",
        )
    return Finding(
        "SPF",
        FAIL,
        "SPF record has an error",
        f"Receivers may ignore the record or treat it as broken. {error}",
        "Correct the record, then scan again.",
    )


def _check_dmarc(result: ScanResult, dns_options: dict[str, Any]) -> list[Finding]:
    domain = result.domain
    try:
        query = query_dmarc_record(domain, **dns_options)
        location = query["location"]
        result.records["dmarc"] = query["record"]
        result.records["dmarc_location"] = location
        result.notes += query["warnings"]
        parsed = parse_dmarc_record(query["record"], location, **dns_options)
    except DMARCError as error:
        if _is_lookup_failure(error):
            return [_unknown("DMARC", error)]
        return [_dmarc_error(error)]

    result.notes += parsed["warnings"]
    tags = parsed["tags"]

    def value(name: str) -> Any:
        return tags[name]["value"] if name in tags else None

    inherited = location != domain
    policy = (value("sp") if inherited else None) or value("p")
    result.records["dmarc_policy"] = policy
    source = f" (inherited from {location})" if inherited else ""

    findings: list[Finding] = []
    if policy == "none":
        findings.append(
            Finding(
                "DMARC",
                WARN,
                "DMARC is only monitoring",
                f'The policy is "none"{source}, so receivers are not asked to block '
                "email that fails the checks.",
                'Review DMARC reports, fix legitimate senders, then move to "quarantine" '
                'and later "reject".',
            )
        )
    elif value("t") == "y":
        findings.append(
            Finding(
                "DMARC",
                WARN,
                "DMARC is in testing mode",
                f'The policy is "{policy}"{source}, but the testing flag (t=y) asks '
                "receivers not to apply it fully.",
                "Remove the testing flag once reports show legitimate mail passing.",
            )
        )
    elif (percent := _partial_percent(query["record"])) is not None:
        findings.append(
            Finding(
                "DMARC",
                WARN,
                "DMARC is only partly enforced",
                f'The policy is "{policy}"{source}, but the record asks receivers to '
                f"apply it to {percent}% of failing email (pct={percent}).",
                "Remove the pct tag once reports show legitimate mail passing.",
            )
        )
    else:
        action = "reject" if policy == "reject" else "treat as suspicious"
        findings.append(
            Finding(
                "DMARC",
                PASS,
                "DMARC is enforced",
                f'The policy is "{policy}"{source}: receivers are asked to {action} '
                "email that fails the checks.",
            )
        )
    if not value("rua"):
        findings.append(
            Finding(
                "DMARC",
                WARN,
                "No DMARC reports requested",
                "The record has no address for aggregate reports, so nobody sees who is "
                "sending email as this domain.",
                'Add a "rua" address to receive the reports.',
            )
        )
    return findings


def _partial_percent(record: str) -> int | None:
    """Return the pct tag if below 100. RFC 9989 dropped it; some receivers still use it."""
    match = re.search(r"(?:^|;)\s*pct\s*=\s*(\d{1,3})\s*(?:;|$)", record, re.IGNORECASE)
    if match and int(match[1]) < 100:
        return int(match[1])
    return None


def _dmarc_error(error: DMARCError) -> Finding:
    if isinstance(error, DMARCRecordNotFound):
        return Finding(
            "DMARC",
            FAIL,
            "No DMARC record",
            "The domain gives receivers no instruction for email that fails "
            "authentication, and gets no reports about it.",
            'Start with a monitoring policy ("p=none") and a report address, then tighten '
            "it once legitimate senders pass.",
        )
    if isinstance(error, MultipleDMARCRecords):
        return Finding(
            "DMARC",
            FAIL,
            "More than one DMARC record",
            "Only one DMARC record is allowed. With several, receivers ignore them all.",
            "Keep one DMARC record and remove the others.",
        )
    return Finding(
        "DMARC",
        FAIL,
        "DMARC record has an error",
        f"Receivers may ignore the record. {error}",
        "Correct the record, then scan again.",
    )
