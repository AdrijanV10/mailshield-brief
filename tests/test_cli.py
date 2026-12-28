import json
import shutil
from pathlib import Path

import pytest

from mailshield import cli

FIXTURES = Path(__file__).parent / "fixtures"
REPORTS = str(FIXTURES / "reports")
WEAK = str(FIXTURES / "scan_weak.json")


@pytest.fixture
def shop(fake_dns):
    fake_dns.mx("shop.test", "10 mail.shop.test.")
    fake_dns.txt("shop.test", "v=spf1 -all")
    return fake_dns


def test_scan_table(shop, capsys):
    assert cli.main(["scan", "shop.test"]) == 0
    out = capsys.readouterr().out
    assert "shop.test: FAIL" in out and "No DMARC record" in out


def test_scan_file_to_json_then_brief(shop, tmp_path, capsys):
    listing = tmp_path / "list.txt"
    listing.write_text("shop.test\ntypo.example\nbad domain\n")
    saved = tmp_path / "out" / "scan.json"
    assert cli.main(["scan", "--file", str(listing), "--format", "json", "--output", str(saved)]) == 0
    assert "skipped line 3" in capsys.readouterr().err
    assert [r["status"] for r in json.loads(saved.read_text())] == ["fail", "not_found"]

    assert cli.main(["brief", "--from-scan", str(saved)]) == 2  # which domain?
    assert cli.main(["brief", "shop.test", "--from-scan", str(saved)]) == 0
    assert "Email security brief: shop.test" in capsys.readouterr().out
    assert cli.main(["brief", "typo.example", "--from-scan", str(saved)]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "Check the spelling" in captured.err


def test_timeout_never_becomes_a_brief(shop, capsys):
    shop.timeout("shop.test")
    assert cli.main(["scan", "shop.test"]) == 1
    capsys.readouterr()
    assert cli.main(["brief", "shop.test"]) == 1
    assert capsys.readouterr().out == ""


def test_brief_html_uses_sender_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("MAILSHIELD_SENDER_NAME", "Ann Lee")
    out = tmp_path / "brief.html"
    assert cli.main(["brief", "--from-scan", WEAK, "--format", "html", "--output", str(out)]) == 0
    assert "Prepared by Ann Lee" in out.read_text(encoding="utf-8")


def test_parse_reports_formats(capsys):
    assert cli.main(["parse-reports", REPORTS, "--month", "2026-11"]) == 0
    assert "# DMARC summary: shop.example" in capsys.readouterr().out
    assert cli.main(["parse-reports", REPORTS, "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 284
    assert cli.main(["parse-reports", REPORTS, "--month", "2025-01"]) == 1


def test_clients_are_never_mixed_in_one_summary(tmp_path, capsys):
    shutil.copytree(REPORTS, tmp_path / "r")
    other = (FIXTURES / "reports" / "reporter-one.xml").read_text().replace("shop.example", "rival.example")
    (tmp_path / "r" / "other.xml").write_text(other)
    assert cli.main(["parse-reports", str(tmp_path / "r")]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "--domain" in captured.err
    assert cli.main(["parse-reports", str(tmp_path / "r"), "--domain", "shop.example"]) == 0
    assert "rival" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ["scan"],
        ["scan", "a.test", "--file", "x.txt"],
        ["scan", "--file", "does-not-exist.txt"],
        ["scan", "not a domain"],
        ["scan", "a.test", "--nameserver", "dns.example"],
        ["scan", "a.test", "--timeout", "0"],
        ["brief"],
        ["parse-reports", REPORTS, "--month", "November"],
    ],
)
def test_usage_errors(argv, capsys):
    assert cli.main(argv) == 2
    assert "error:" in capsys.readouterr().err


def test_dns_settings_precedence(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "scan_domain", lambda d, **kw: seen.append(kw) or cli.ScanResult(d, "pass", ""))
    cli.main(["scan", "a.test"])
    monkeypatch.setenv("MAILSHIELD_NAMESERVERS", "9.9.9.9")
    cli.main(["scan", "a.test"])
    cli.main(["scan", "a.test", "--nameserver", "system"])
    assert [s["nameservers"] for s in seen] == [["1.1.1.1", "8.8.8.8"], ["9.9.9.9"], None]
