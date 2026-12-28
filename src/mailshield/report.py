"""Render the Prospect Brief and the Monthly Client Summary.

Each document is built once as a list of simple blocks, then rendered as
Markdown or HTML. All escaping happens in the two renderers, because domain
names, DNS records and report contents come from outside.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import datetime

from mailshield.parser import Source, Summary
from mailshield.scanner import FAIL, PASS, WARN, ScanResult

STATUS_LABELS = {PASS: "OK", WARN: "Could be better", FAIL: "Needs fixing"}
MAX_TABLE_SOURCES = 10
MAX_REVIEW_SOURCES = 5


@dataclass
class Heading:
    text: str


@dataclass
class Text:
    text: str
    small: bool = False


@dataclass
class Items:
    items: list[str]
    numbered: bool = False


@dataclass
class Table:
    headers: list[str]
    rows: list[list[str]]
    numeric: set[int] = field(default_factory=set)  # right-aligned column indexes


Block = Heading | Text | Items | Table


@dataclass
class Document:
    title: str
    subtitle: str
    blocks: list[Block]


# --- Prospect Brief ---------------------------------------------------------


def build_brief(result: ScanResult, *, sender: str = "", contact: str = "") -> Document:
    """Build the one-page brief. Refuses results that did not reach a conclusion."""
    if result.status not in STATUS_LABELS:
        reason = " ".join(result.notes[:1]) or "Some lookups did not complete."
        raise ValueError(f"no brief for {result.domain}: the scan was inconclusive. {reason}")

    openings = {
        PASS: "The public email security settings we checked are in good shape.",
        WARN: "The basics are in place, with some room for improvement.",
        FAIL: "We found email security settings that need attention.",
    }
    blocks: list[Block] = [
        Text(openings[result.status]),
        Heading("What we found"),
        Table(
            ["Check", "Result", "Details"],
            [
                [f.check, STATUS_LABELS.get(f.status, f.status), f"{f.title}. {_clip(f.detail, 260)}"]
                for f in result.findings
            ],
        ),
    ]

    if result.status != PASS:
        blocks += [Heading("Why it matters"), Text(_why_it_matters(result))]
    steps = [f"{f.check}: {f.remediation}" for f in result.findings if f.remediation and f.status != PASS]
    if steps:
        blocks += [Heading("Suggested next steps"), Items(steps, numbered=True)]

    records = [
        f"{label}: {_clip(str(result.records[key]), 200)}"
        for key, label in (("spf", "SPF"), ("dmarc", "DMARC"))
        if result.records.get(key)
    ]
    if records:
        blocks += [Heading("Records seen"), Items(records)]

    blocks.append(
        Text(
            "Scope: this brief is based only on public DNS records on the date shown. No "
            "systems were accessed or tested and no email was sent. DKIM, the third email "
            "authentication standard, was not checked because it cannot be fully seen from "
            "outside.",
            small=True,
        )
    )
    return Document(
        f"Email security brief: {result.domain}",
        _byline(_date(result.scanned_at), sender, contact),
        blocks,
    )


def _why_it_matters(result: ScanResult) -> str:
    enforced = any(f.check == "DMARC" and f.status == PASS for f in result.findings)
    if enforced:
        return (
            "DMARC enforcement already helps protect the domain name from being misused. "
            "Closing the remaining gaps makes delivery of legitimate email more dependable "
            "and problems easier to notice."
        )
    return (
        "SPF and DMARC tell receiving mail servers which messages really come from a "
        "business. Without enforced DMARC, it is easier for someone else to send email that "
        "appears to come from the domain, such as a fake invoice. Complete settings also "
        "help legitimate email reach the inbox."
    )


# --- Monthly Client Summary -------------------------------------------------


def build_summary(summary: Summary, *, sender: str = "", contact: str = "") -> Document:
    policy = summary.policy.get("p", "").lower()
    blocks: list[Block] = []

    if summary.total == 0:
        blocks.append(Text("The reports for this period contain no messages."))
    else:
        blocks += [
            Text(
                f"{_percent(summary.passed, summary.total)} of reported messages "
                f"({summary.passed:,} of {summary.total:,}) passed DMARC. "
                f"{summary.failed:,} did not."
            ),
            Heading("At a glance"),
            Items(
                [
                    f"Reports received: {summary.report_count} from {', '.join(summary.reporters)}",
                    f"Sending sources seen: {len(summary.sources)}",
                    f'Published policy: "{policy or "not stated"}"',
                    f"Sent to spam or quarantined: {summary.disposition('quarantine'):,}",
                    f"Rejected: {summary.disposition('reject'):,}",
                ]
            ),
            Heading("Who is sending as your domain"),
            Table(
                ["Source IP", "Messages", "Passed DMARC", "DKIM aligned", "SPF aligned"],
                [
                    [
                        s.ip,
                        f"{s.count:,}",
                        _percent(s.passed, s.count),
                        _percent(s.dkim_aligned, s.count),
                        _percent(s.spf_aligned, s.count),
                    ]
                    for s in summary.sources[:MAX_TABLE_SOURCES]
                ],
                numeric={1, 2, 3, 4},
            ),
        ]
        hidden = summary.sources[MAX_TABLE_SOURCES:]
        if hidden:
            blocks.append(
                Text(
                    f"Plus {len(hidden)} smaller source(s) with "
                    f"{sum(s.count for s in hidden):,} messages.",
                    small=True,
                )
            )

        review = sorted((s for s in summary.sources if s.failed), key=lambda s: -s.failed)
        if review:
            blocks += [
                Heading("Sources to review"),
                Items([_review_line(s) for s in review[:MAX_REVIEW_SOURCES]]),
            ]
            if len(review) > MAX_REVIEW_SOURCES:
                blocks.append(
                    Text(f"{len(review) - MAX_REVIEW_SOURCES} more source(s) had failures.", small=True)
                )
        blocks += [Heading("Recommended next step"), Text(_policy_advice(summary, policy))]

    blocks.append(
        Text(
            "How to read this: a message passes DMARC when DKIM or SPF passes for the same "
            "domain shown in the From address. A failure does not prove abuse; forwarding and "
            "services that are not fully set up also cause failures. Figures cover only the "
            "mail providers that sent reports.",
            small=True,
        )
    )
    period = f"{summary.begin:%d %b %Y} to {summary.end:%d %b %Y}"
    return Document(
        f"DMARC summary: {', '.join(summary.domains)}",
        _byline(period, sender, contact),
        blocks,
    )


def _review_line(source: Source) -> str:
    line = f"{source.ip}: {source.failed:,} of {source.count:,} messages failed."
    services = [name for name, _ in source.failed_as.most_common(2)]
    if services:
        return (
            f"{line} They authenticated as {', '.join(services)}, which does not match the From "
            "address. If you use this service, set up its custom domain authentication."
        )
    return (
        f"{line} No passing DKIM or SPF was reported. Check whether this is one of your "
        "servers or services."
    )


def _policy_advice(summary: Summary, policy: str) -> str:
    if policy in ("quarantine", "reject"):
        if summary.failed:
            return (
                "Your policy is enforced. Check the sources above so that legitimate email is "
                "not being blocked."
            )
        if policy == "quarantine":
            return (
                "Your policy is enforced and everything reported passed. If this holds over "
                'several weeks, consider moving to "reject".'
            )
        return "Your policy is at its strongest setting and everything reported passed. Keep monitoring."
    if summary.failed:
        return (
            "Keep the current policy for now. Identify the sources above and fix the ones you "
            "recognize before moving to a stricter policy."
        )
    return (
        "Everything reported passed. If this holds over several weeks and covers all your "
        'sending services, consider moving to "quarantine".'
    )


# --- Shared helpers ---------------------------------------------------------


def _percent(part: int, whole: int) -> str:
    if not whole:
        return "n/a"
    # Never round up to 100% (or down to 0%) when that would hide a failure.
    value = 100 * part / whole
    if 0 < part < whole:
        value = min(max(value, 0.1), 99.9)
    return f"{value:.1f}".removesuffix(".0") + "%"


def _clip(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _date(iso: str) -> str:
    try:
        return f"{datetime.fromisoformat(iso):%d %b %Y}"
    except ValueError:
        return iso


def _byline(when: str, sender: str, contact: str) -> str:
    prepared = f"Prepared by {sender}" if sender else ""
    return " · ".join(part for part in (when, prepared, contact) if part)


# --- Renderers --------------------------------------------------------------


def _md(text: str) -> str:
    return re.sub(r"([\\`*_\[\]<>|#~&])", r"\\\1", " ".join(text.split()))


def render_markdown(document: Document) -> str:
    parts = [f"# {_md(document.title)}", _md(document.subtitle)]
    for block in document.blocks:
        match block:
            case Heading(text):
                parts.append(f"## {_md(text)}")
            case Text(text, small):
                parts.append(f"*{_md(text)}*" if small else _md(text))
            case Items(items, numbered):
                parts.append(
                    "\n".join(
                        f"{f'{i}.' if numbered else '-'} {_md(item)}"
                        for i, item in enumerate(items, 1)
                    )
                )
            case Table(headers, rows, numeric):
                rule = ["---:" if i in numeric else "---" for i in range(len(headers))]
                lines = [map(_md, headers), rule, *(map(_md, row) for row in rows)]
                parts.append("\n".join(f"| {' | '.join(cells)} |" for cells in lines))
    return "\n\n".join(parts) + "\n"


_CSS = """
@page { size: letter; margin: 14mm; }
* { box-sizing: border-box; }
body { font: 15px/1.5 "Segoe UI", system-ui, sans-serif; color: #1f2933; background: #fff;
  max-width: 780px; margin: 0 auto; padding: 32px 20px; }
h1 { font-size: 25px; line-height: 1.25; margin: 0; overflow-wrap: anywhere; }
h2 { font-size: 17px; margin: 22px 0 6px; }
p, ul, ol { margin: 6px 0; }
ul, ol { padding-left: 22px; }
li { margin: 4px 0; overflow-wrap: anywhere; }
.subtitle, .small { color: #52606d; }
.small { font-size: 13px; margin-top: 16px; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 7px 10px 7px 0;
  border-bottom: 1px solid #d5dbe1; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.status { font-weight: 600; white-space: nowrap; }
.pass { color: #17653a; } .warn { color: #8a5300; } .fail { color: #b42318; }
@media print {
  body { font-size: 10.5pt; line-height: 1.4; max-width: none; padding: 0; }
  h1 { font-size: 17pt; } h2 { font-size: 12pt; margin-top: 12pt; break-after: avoid; }
  .small { font-size: 9pt; } .scroll { overflow: visible; }
  tr, li { break-inside: avoid; }
}
"""


def render_html(document: Document) -> str:
    esc = html.escape
    status_class = {label: status for status, label in STATUS_LABELS.items()}

    def cell(tag: str, text: str, index: int, numeric: set[int]) -> str:
        css = "num" if index in numeric else ""
        if tag == "td" and text in status_class:
            css = f"status {status_class[text]}"
        attribute = f' class="{css}"' if css else ""
        return f"<{tag}{attribute}>{esc(text)}</{tag}>"

    body = [f"<h1>{esc(document.title)}</h1>", f'<p class="subtitle">{esc(document.subtitle)}</p>']
    for block in document.blocks:
        match block:
            case Heading(text):
                body.append(f"<h2>{esc(text)}</h2>")
            case Text(text, small):
                body.append(f'<p class="small">{esc(text)}</p>' if small else f"<p>{esc(text)}</p>")
            case Items(items, numbered):
                tag = "ol" if numbered else "ul"
                body.append(f"<{tag}>{''.join(f'<li>{esc(i)}</li>' for i in items)}</{tag}>")
            case Table(headers, rows, numeric):
                head = "".join(cell("th", h, i, numeric) for i, h in enumerate(headers))
                lines = "".join(
                    f"<tr>{''.join(cell('td', c, i, numeric) for i, c in enumerate(row))}</tr>"
                    for row in rows
                )
                body.append(
                    f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
                    f"<tbody>{lines}</tbody></table></div>"
                )
    content = "\n".join(body)
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{esc(document.title)}</title>\n<style>{_CSS}</style>\n</head>\n"
        f"<body>\n{content}\n</body>\n</html>\n"
    )
