import gzip
import zipfile
from pathlib import Path

import pytest

from mailshield import parser
from mailshield.parser import ReportError, load_reports, parse_report, summarize

REPORTS = Path(__file__).parent / "fixtures" / "reports"
XML = (REPORTS / "reporter-one.xml").read_bytes()


def test_loads_xml_gz_and_zip_from_folder():
    reports, problems = load_reports([REPORTS])
    assert problems == []
    assert {r.org_name for r in reports} == {"Reporter One", "Reporter Two", "Reporter Three"}
    assert {r.domain for r in reports} == {"shop.example"}


def test_summary_totals_by_source():
    summary = summarize(load_reports([REPORTS])[0])
    assert (summary.total, summary.passed, summary.failed) == (284, 234, 50)
    assert summary.policy["p"] == "none"
    assert summary.report_count == 3

    main, news, stray, v6 = summary.sources
    assert (main.ip, main.count, main.passed) == ("192.0.2.10", 225, 225)
    # DKIM alignment alone is enough to pass DMARC; so is SPF alone.
    assert (main.dkim_aligned, main.spf_aligned) == (225, 150)
    assert (v6.ip, v6.passed, v6.dkim_aligned) == ("2001:db8::25", 9, 0)
    # Raw DKIM/SPF passed for another domain, which is not alignment.
    assert (news.passed, news.authenticated_as["mailer.example (DKIM)"]) == (0, 40)
    assert (stray.count, stray.failed, dict(stray.authenticated_as)) == (10, 10, {})


def test_filters():
    reports, _ = load_reports([REPORTS])
    assert summarize(reports, month="2026-11").total == 284
    assert summarize(reports, month="2026-10") is None
    assert summarize(reports, domain="other.example") is None


def test_duplicate_report_counted_once(tmp_path):
    (tmp_path / "copy.xml.gz").write_bytes(gzip.compress(XML))
    reports, problems = load_reports([REPORTS / "reporter-one.xml", tmp_path])
    assert len(reports) == 1
    assert "duplicate" in problems[0]


def test_bad_files_are_reported_and_do_not_stop_others(tmp_path):
    (tmp_path / "a.xml").write_text("<feedback>")
    (tmp_path / "b.xml").write_text("<html/>")
    (tmp_path / "c.gz").write_bytes(gzip.compress(XML)[:-30])
    (tmp_path / "d.zip").write_bytes(b"PK\x03\x04broken")
    with zipfile.ZipFile(tmp_path / "e.zip", "w") as archive:
        archive.writestr("readme.txt", "hi")
    (tmp_path / "f.xml").write_bytes(XML)
    reports, problems = load_reports([tmp_path, tmp_path / "missing.xml"])
    assert len(reports) == 1
    assert len(problems) == 6


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_dtd_is_refused(encoding):
    xml = '<!DOCTYPE feedback [<!ENTITY a "aaaa">]><feedback>&a;</feedback>'
    with pytest.raises(ReportError, match="DTD"):
        parse_report(xml.encode(encoding))


def test_decompression_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(parser, "MAX_XML_BYTES", 1000)
    (tmp_path / "bomb.gz").write_bytes(gzip.compress(b" " * 100_000))
    with zipfile.ZipFile(tmp_path / "bomb.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.xml", b" " * 100_000)
    reports, problems = load_reports([tmp_path])
    assert reports == [] and len(problems) == 2
    assert all("limit" in p for p in problems)


def test_unreadable_rows_are_counted_not_hidden():
    xml = XML.replace(b"<count>40</count>", b"<count>lots</count>")
    report = parse_report(xml)
    assert (len(report.rows), report.skipped_rows) == (2, 1)


def test_bad_zip_entry_does_not_hide_later_ones(tmp_path):
    with zipfile.ZipFile(tmp_path / "mixed.zip", "w") as archive:
        archive.writestr("1.xml", "<html/>")
        archive.writestr("2.xml", XML)
    reports, problems = load_reports([tmp_path])
    assert (len(reports), len(problems)) == (1, 1)
