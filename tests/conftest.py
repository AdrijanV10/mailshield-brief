import socket

import checkdmarc.utils
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail loudly if a test tries to reach the network."""

    def blocked(*args, **kwargs):
        raise AssertionError("tests must not use the network")

    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, blocked)
    for name in ("MAILSHIELD_NAMESERVERS", "MAILSHIELD_DNS_TIMEOUT",
                 "MAILSHIELD_SENDER_NAME", "MAILSHIELD_SENDER_CONTACT"):
        monkeypatch.delenv(name, raising=False)


class FakeDNS:
    """Answers DNS queries from a dict, beneath checkdmarc's real code.

    zone maps (name, type) to a list of record strings or an exception.
    A name with no records of any type is NXDOMAIN.
    """

    def __init__(self):
        self.zone = {}
        self.queries = []

    def txt(self, name, *values):
        self.zone[(name, "TXT")] = [f'"{v}"' for v in values]

    def mx(self, name, *values):
        self.zone[(name, "MX")] = list(values)

    def timeout(self, name, rdtype="TXT"):
        self.zone[(name, rdtype)] = dns.resolver.LifetimeTimeout(timeout=4.0, errors=[])

    def resolve(self, _resolver, qname, rdtype="A", *args, **kwargs):
        name = str(qname).rstrip(".").lower()
        rdtype = rdtype if isinstance(rdtype, str) else dns.rdatatype.to_text(rdtype)
        self.queries.append((name, rdtype))
        answer = self.zone.get((name, rdtype))
        if isinstance(answer, Exception):
            raise answer
        if answer is None:
            exists = any(n == name or n.endswith("." + name) for n, _ in self.zone)
            if exists:
                raise dns.resolver.NoAnswer("no answer")
            raise dns.resolver.NXDOMAIN(qnames=[dns.name.from_text(name)], responses={})
        return [dns.rdata.from_text(dns.rdataclass.IN, rdtype, text) for text in answer]


@pytest.fixture
def fake_dns(monkeypatch):
    fake = FakeDNS()
    monkeypatch.setattr(
        dns.resolver.Resolver, "resolve", lambda self, *a, **k: fake.resolve(self, *a, **k)
    )
    checkdmarc.utils.DNS_CACHE.clear()
    yield fake
    checkdmarc.utils.DNS_CACHE.clear()
