import pytest

from mailshield import scanner
from mailshield.scanner import ScanResult, load_domains, normalize_domain, scan_domain

D = "shop.test"
GOOD_SPF = "v=spf1 ip4:192.0.2.1 -all"
GOOD_DMARC = f"v=DMARC1; p=reject; rua=mailto:dmarc@{D}"


@pytest.fixture
def zone(fake_dns):
    fake_dns.mx(D, f"10 mail.{D}.")
    fake_dns.txt(D, GOOD_SPF)
    fake_dns.txt(f"_dmarc.{D}", GOOD_DMARC)
    return fake_dns


def titles(result, check):
    return [(f.status, f.title) for f in result.findings if f.check == check]


def test_healthy_domain_passes(zone):
    result = scan_domain(D)
    assert result.status == "pass"
    assert result.records["dmarc_policy"] == "reject"
    assert result.records["mx"] == [f"mail.{D}"]


def test_only_dns_record_types_are_queried(zone):
    scan_domain(D)
    assert {t for _, t in zone.queries} <= {"MX", "TXT", "SPF", "CNAME", "A", "AAAA"}


@pytest.mark.parametrize(
    "record, status, title",
    [
        ("v=spf1 ip4:192.0.2.1 ~all", "pass", "SPF is set up"),
        ("v=spf1 +all", "fail", "SPF allows any server to send as this domain"),
        ("v=spf1 all", "fail", "SPF allows any server to send as this domain"),
        ("v=spf1 ip4:192.0.2.1 ?all", "warn", "SPF does not say what to do with unlisted senders"),
        ("v=spf1 ip4:192.0.2.1", "warn", "SPF does not say what to do with unlisted senders"),
        ("v=spf1 ip4:not-an-ip -all", "fail", "SPF record has an error"),
        ("v=spf1 include:gone.test -all", "fail", "SPF record has an error"),
    ],
)
def test_spf_records(zone, record, status, title):
    zone.txt(D, record)
    assert titles(scan_domain(D), "SPF") == [(status, title)]


def test_spf_missing(zone):
    zone.txt(D, "some-other-verification=1")
    assert titles(scan_domain(D), "SPF") == [("fail", "No SPF record")]


def test_spf_multiple(zone):
    zone.txt(D, GOOD_SPF, "v=spf1 -all")
    assert titles(scan_domain(D), "SPF") == [("fail", "More than one SPF record")]


def test_spf_too_many_lookups(zone):
    includes = " ".join(f"include:s{i}.test" for i in range(11))
    zone.txt(D, f"v=spf1 {includes} -all")
    for i in range(11):
        zone.txt(f"s{i}.test", "v=spf1 ip4:192.0.2.9 -all")
    assert titles(scan_domain(D), "SPF") == [("fail", "SPF needs too many DNS lookups")]


def test_spf_advice_for_domain_without_mail(zone):
    zone.mx(D, "0 .")
    zone.txt(D, "unrelated")
    finding = next(f for f in scan_domain(D).findings if f.check == "SPF")
    assert "v=spf1 -all" in finding.remediation


@pytest.mark.parametrize("name", [D, "inc.test"])
def test_spf_timeout_is_unknown_not_missing(zone, name):
    """checkdmarc calls a timeout "record not found"; that must not reach a brief."""
    zone.txt(D, "v=spf1 include:inc.test -all")
    zone.timeout(name)
    result = scan_domain(D)
    assert titles(result, "SPF") == [("unknown", "SPF could not be checked")]
    assert result.status == "unknown"


@pytest.mark.parametrize("name", [f"_dmarc.{D}", "_dmarc.test"])
def test_dmarc_timeout_is_unknown(zone, name):
    if name == "_dmarc.test":
        del zone.zone[(f"_dmarc.{D}", "TXT")]
    zone.timeout(name)
    assert titles(scan_domain(D), "DMARC") == [("unknown", "DMARC could not be checked")]


@pytest.mark.parametrize(
    "record, expected",
    [
        (f"v=DMARC1; p=quarantine; rua=mailto:a@{D}", [("pass", "DMARC is enforced")]),
        (f"v=DMARC1; p=none; rua=mailto:a@{D}", [("warn", "DMARC is only monitoring")]),
        (f"v=DMARC1; p=reject; t=y; rua=mailto:a@{D}", [("warn", "DMARC is in testing mode")]),
        ("v=DMARC1; p=reject", [("pass", "DMARC is enforced"), ("warn", "No DMARC reports requested")]),
        (f"v=DMARC1; p=reject; pct=20; rua=mailto:a@{D}", [("warn", "DMARC is only partly enforced")]),
        (f"v=DMARC1; p=reject; pct=100; rua=mailto:a@{D}", [("pass", "DMARC is enforced")]),
        ("v=DMARC1; p=banana", [("fail", "DMARC record has an error")]),
    ],
)
def test_dmarc_records(zone, record, expected):
    zone.txt(f"_dmarc.{D}", record)
    assert titles(scan_domain(D), "DMARC") == expected


def test_dmarc_missing(zone):
    del zone.zone[(f"_dmarc.{D}", "TXT")]
    assert titles(scan_domain(D), "DMARC") == [("fail", "No DMARC record")]


def test_dmarc_multiple(zone):
    zone.txt(f"_dmarc.{D}", GOOD_DMARC, "v=DMARC1; p=none")
    assert titles(scan_domain(D), "DMARC") == [("fail", "More than one DMARC record")]


def test_subdomain_uses_inherited_subdomain_policy(zone):
    zone.txt(f"_dmarc.{D}", f"v=DMARC1; p=reject; sp=none; rua=mailto:a@{D}")
    zone.txt(f"news.{D}", GOOD_SPF)
    result = scan_domain(f"news.{D}")
    assert result.records["dmarc_location"] == D
    assert titles(result, "DMARC") == [("warn", "DMARC is only monitoring")]


def test_nonexistent_domain_has_no_findings(fake_dns):
    result = scan_domain("typo.test")
    assert (result.status, result.findings) == ("not_found", [])


def test_unexpected_error_does_not_stop_batch(zone, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(scanner, "query_spf_record", broken)
    results = scanner.scan_domains([D, D])
    assert [r.status for r in results] == ["unknown", "unknown"]


def test_result_round_trip(zone):
    result = scan_domain(D)
    assert ScanResult.from_dict(result.to_dict()) == result
    with pytest.raises(ValueError):
        ScanResult.from_dict({"domain": "x"})


@pytest.mark.parametrize(
    "raw, clean",
    [
        (" Example.COM. ", "example.com"),
        ("https://www.example.com/contact?x=1", "example.com"),
        ("example.com:443", "example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_normalize_domain(raw, clean):
    assert normalize_domain(raw) == clean


@pytest.mark.parametrize("raw", ["", "localhost", "192.0.2.1", "a b.com", "me@example.com", "-x.com", "a..com"])
def test_normalize_domain_rejects(raw):
    with pytest.raises(ValueError):
        normalize_domain(raw)


def test_load_txt(tmp_path):
    path = tmp_path / "list.txt"
    path.write_text("# prospects\na.test\nA.test # again\n\nnot a domain\nb.test\n")
    domains, problems = load_domains(path)
    assert domains == ["a.test", "b.test"]
    assert len(problems) == 1 and "line 5" in problems[0]


def test_load_csv(tmp_path):
    path = tmp_path / "list.csv"
    path.write_text("\ufeffName,Domain\nAnn,a.test\n\nBob,oops\n", encoding="utf-8")
    domains, problems = load_domains(path)
    assert domains == ["a.test"]
    assert "line 4" in problems[0]
    path.write_text("c.test,Cat\n")
    assert load_domains(path)[0] == ["c.test"]
