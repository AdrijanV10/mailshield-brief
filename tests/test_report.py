import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from mailshield.parser import Report, Row, load_reports, summarize
from mailshield.report import _percent, build_brief, build_summary, render_html, render_markdown
from mailshield.scanner import Finding, ScanResult

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def weak():
    return ScanResult.from_dict(json.loads((FIXTURES / "scan_weak.json").read_text())[0])


def summary_of(*rows, policy="none"):
    day = datetime(2026, 11, 1, tzinfo=timezone.utc)
    return summarize([Report("Org", "1", "shop.example", day, day, {"p": policy}, list(rows))])


def row(ip="192.0.2.1", count=1, ok=True, auth=()):
    return Row(ip, count, "none", ok, False, "shop.example", list(auth))


def test_brief_content(weak):
    text = render_markdown(build_brief(weak, sender="Ann Lee", contact="ann@example.com"))
    assert "# Email security brief: shop.example" in text
    assert "01 Dec 2026 · Prepared by Ann Lee · ann@example.com" in text
    assert "| DMARC | Needs fixing | No DMARC record." in text
    assert "1. SPF: Once every legitimate sender" in text
    assert "DKIM, the third email authentication standard, was not checked" in text


@pytest.mark.parametrize("status", ["unknown", "not_found"])
def test_no_brief_without_a_conclusion(weak, status):
    weak.status = status
    with pytest.raises(ValueError, match="inconclusive"):
        build_brief(weak)


def test_brief_for_healthy_domain_makes_no_warning(weak):
    weak.status = "pass"
    weak.findings = [Finding("DMARC", "pass", "DMARC is enforced", "Fine.")]
    text = render_markdown(build_brief(weak))
    assert "good shape" in text
    assert "Why it matters" not in text and "next steps" not in text


def test_external_text_is_escaped(weak):
    weak.records["spf"] = 'v=spf1 <script>alert("x")</script> [a](http://b) | c'
    document = build_brief(weak, sender="<b>Me</b>")
    page = render_html(document)
    assert "<script" not in page and "<b>" not in page
    text = render_markdown(document)
    assert r"\<script\>" in text and r"\[a\](http://b) \| c" in text


def test_summary_content():
    summary = summarize(load_reports([FIXTURES / "reports"])[0])
    document = build_summary(summary)
    text = render_markdown(document)
    assert "82.4% of reported messages (234 of 284) passed DMARC" in text
    assert "They authenticated as mailer.example (DKIM)" in text
    assert "Keep the current policy for now" in text
    assert '<td class="num">225</td>' in render_html(document)


def test_review_names_only_what_failing_messages_used():
    summary = summary_of(
        row(count=9, auth=["shop.example (DKIM)"]),
        row(count=1, ok=False, auth=["other.example (SPF)"]),
    )
    text = render_markdown(build_summary(summary))
    assert "1 of 10 messages failed. They authenticated as other.example (SPF)" in text
    assert "shop.example (DKIM)" not in text


@pytest.mark.parametrize(
    "policy, ok, advice",
    [
        ("none", True, 'consider moving to "quarantine"'),
        ("none", False, "Keep the current policy"),
        ("quarantine", True, 'consider moving to "reject"'),
        ("reject", False, "not being blocked"),
        ("reject", True, "strongest setting"),
    ],
)
def test_policy_advice(policy, ok, advice):
    assert advice in render_markdown(build_summary(summary_of(row(ok=ok), policy=policy)))


def test_empty_and_long_summaries():
    assert "contain no messages" in render_markdown(build_summary(summary_of()))
    many = summary_of(*(row(ip=f"192.0.2.{i}", ok=False) for i in range(1, 15)))
    text = render_markdown(build_summary(many))
    assert "Plus 4 smaller source(s) with 4 messages" in text
    assert "9 more source(s) had failures" in text


def test_percent_never_hides_a_failure():
    assert _percent(99_999, 100_000) == "99.9%"
    assert _percent(1, 100_000) == "0.1%"
    assert (_percent(5, 5), _percent(0, 5), _percent(0, 0)) == ("100%", "0%", "n/a")
