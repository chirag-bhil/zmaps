"""Shodan parsers, summaries, key handling and error scrubbing (all offline)."""

import sys
import types

import pytest

from osintmap import recon, shodan, tools
from osintmap.http import UpstreamError


class FakeResponse:
    def __init__(self, status, payload):
        self.status = status
        self._payload = payload
        self.headers = {}
        self.body = b""
        self.url = ""

    def json(self, source=None):
        return self._payload


def status_of(call):
    with pytest.raises(UpstreamError) as err:
        call()
    return err.value.status, str(err.value)


def test_parse_host_fields_services_and_vulns(fixture):
    raw = fixture("shodan_host.json")
    result = shodan.parse_host(raw, "8.8.8.8")
    assert result["ip"] == "8.8.8.8"
    assert result["org"] == "Google LLC" and result["isp"] == "Google LLC"
    assert result["asn"] == "AS15169" and result["country"] == "United States"
    assert result["city"] == "Mountain View"
    assert result["lat"] == pytest.approx(37.4056) and result["lon"] == pytest.approx(-122.0775)
    assert result["os"] == "Linux"
    assert result["hostnames"] == ["dns.google"] and result["domains"] == ["google.com"]
    assert result["tags"] == ["cloud", "dns"]
    assert result["ports"] == [22, 53, 443]
    assert result["vulns"] == ["CVE-2023-44487"]
    assert result["last_update"] == "2026-12-01T10:20:30.123456"

    services = result["services"]
    assert [service["port"] for service in services] == [22, 53, 443]
    ssh, dns, http = services
    assert ssh["transport"] == "tcp" and ssh["product"] == "OpenSSH" and ssh["version"] == "9.6"
    assert ssh["module"] == "ssh" and ssh["cpe"] == ["cpe:/a:openbsd:openssh:9.6"]
    assert dns["transport"] == "udp" and dns["product"] == "dns-udp"
    assert http["product"] == "nginx" and http["version"] == "1.24.0"
    assert http["cpe"] == ["cpe:/a:nginx:nginx:1.24.0", "cpe:/a:nginx:nginx"]
    assert http["module"] == "http"
    assert http["banner"] and "\n" not in http["banner"] and len(http["banner"]) <= 200


def test_parse_host_sorts_unique_ports_and_falls_back_to_data(fixture):
    raw = fixture("shodan_host.json")
    raw["ports"] = [443, 22, 53, 443, 22]
    assert shodan.parse_host(raw, "8.8.8.8")["ports"] == [22, 53, 443]
    raw = fixture("shodan_host.json")
    del raw["ports"]
    assert shodan.parse_host(raw, "8.8.8.8")["ports"] == [22, 53, 443]
    code, message = status_of(lambda: shodan.parse_host([], "8.8.8.8"))
    assert code == 502 and "unexpected" in message


def test_parse_internetdb(fixture):
    raw = fixture("shodan_internetdb.json")
    result = shodan.parse_internetdb(raw, "8.8.8.8")
    assert result == {
        "ip": "8.8.8.8",
        "ports": [22, 53, 443],
        "hostnames": ["dns.google"],
        "cpes": ["cpe:/a:nginx:nginx:1.24.0", "cpe:/a:openbsd:openssh:9.6"],
        "tags": ["cloud", "dns"],
        "vulns": ["CVE-2023-44487"],
    }
    code, message = status_of(lambda: shodan.parse_internetdb("nope", "8.8.8.8"))
    assert code == 502 and "InternetDB" in message


def test_parse_search_caps_facets_and_matches(fixture):
    raw = fixture("shodan_search.json")
    result = shodan.parse_search(raw)
    assert result["total"] == 12345
    assert len(result["facets"]["country"]) == 5
    assert [entry["value"] for entry in result["facets"]["country"]] == ["IN", "US", "DE", "FR", "SG"]
    assert result["facets"]["country"][0] == {"value": "IN", "count": 4200}
    assert len(result["matches"]) == 25
    first = result["matches"][0]
    assert first["ip"] == "203.0.113.1" and first["port"] == 27017
    assert first["product"] == "MongoDB" and first["version"] == "6.0.5"
    assert first["org"] == "Example Org 1"
    assert first["country"] == "India" and first["city"] == "Mumbai"
    assert first["lat"] == pytest.approx(19.076) and first["lon"] == pytest.approx(72.8777)
    code, message = status_of(lambda: shodan.parse_search([]))
    assert code == 502 and "unexpected" in message


def test_search_summary_rows(fixture):
    result = shodan.parse_search(fixture("shodan_search.json"))
    rows = shodan.search_summary(result, "product:mongodb country:IN")
    labels = [row[0] for row in rows]
    assert labels[:2] == ["Query", "Total matches"]
    assert rows[0][1] == "product:mongodb country:IN" and rows[1][1] == "12,345"
    assert labels[2:7] == [f"Facets · {name}" for name in ("country", "org", "product", "port", "vuln")]
    assert rows[2][1].startswith("IN (4,200), US (3,100)")
    top = dict(rows)["Top results"]
    assert top.count(";") == 14
    assert "203.0.113.1:27017 MongoDB 6.0.5 — Example Org 1, India" in top
    assert dict(shodan.search_summary({"total": 0, "facets": {}, "matches": []}, "q"))["Total matches"] == "0"


def test_host_summary_with_key_rows(fixture):
    result = shodan.parse_host(fixture("shodan_host.json"), "8.8.8.8")
    rows = shodan.host_summary(result, True)
    table = dict(rows)
    for label in ("IP", "Organisation", "ISP", "ASN", "Country/City", "OS", "Hostnames", "Domains",
                  "Tags", "Open ports", "Services", "CVEs", "Last update"):
        assert label in table, label
    assert table["IP"] == "8.8.8.8"
    assert table["ASN"] == "AS15169"
    assert table["Country/City"] == "United States, Mountain View"
    assert table["Open ports"] == "3: 22, 53, 443"
    assert "443/tcp nginx 1.24.0" in table["Services"]
    assert table["CVEs"] == "CVE-2023-44487"
    assert table["Last update"] == "2026-12-01T10:20:30"

    no_vulns = dict(result, vulns=[], asn="15169")
    other = dict(shodan.host_summary(no_vulns, True))
    assert other["CVEs"] == "none seen"
    assert other["ASN"] == "AS15169"


def test_host_summary_without_key_uses_internetdb_source_row(fixture):
    result = shodan.parse_internetdb(fixture("shodan_internetdb.json"), "8.8.8.8")
    rows = shodan.host_summary(result, False)
    assert rows[0] == ["Source", "InternetDB (no Shodan key) — open ports, hostnames and known CVEs only"]
    table = dict(rows)
    assert table["IP"] == "8.8.8.8"
    assert table["Open ports"] == "3: 22, 53, 443"
    assert table["Hostnames"] == "dns.google"
    assert table["Tags"] == "cloud, dns"
    assert table["CVEs"] == "CVE-2023-44487"
    assert table["CPEs"] == "cpe:/a:nginx:nginx:1.24.0, cpe:/a:openbsd:openssh:9.6"

    empty = {"ip": "8.8.8.8", "ports": [], "hostnames": [], "tags": [], "vulns": [], "cpes": []}
    empty_rows = shodan.host_summary(empty, False)
    assert [row[0] for row in empty_rows] == ["Source", "IP", "CVEs"]
    assert dict(empty_rows)["CVEs"] == "none seen"


def test_host_with_key_calls_shodan_api(monkeypatch, fixture):
    calls = []
    payload = fixture("shodan_host.json")

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse(200, payload)

    monkeypatch.setattr(shodan, "shodan_key", lambda: "test-key")
    monkeypatch.setattr(shodan.net, "get", fake_get)
    answer = shodan.host("8.8.8.8")
    assert len(calls) == 1
    url, kwargs = calls[0]
    assert url == "https://api.shodan.io/shodan/host/8.8.8.8"
    assert kwargs["params"]["key"] == "test-key"
    assert answer["target"] == "8.8.8.8"
    assert answer["sources"] == ["Shodan API (api.shodan.io)"]
    assert answer["result"]["ip"] == "8.8.8.8"
    assert dict(answer["summary"])["IP"] == "8.8.8.8"


def test_host_without_key_uses_internetdb_and_never_calls_keyed_api(monkeypatch, fixture):
    calls = []
    payload = fixture("shodan_internetdb.json")

    def fake_json(url, **kwargs):
        calls.append((url, kwargs))
        return payload

    def no_get(*args, **kwargs):
        raise AssertionError("keyed Shodan API must not be called without a key")

    monkeypatch.setattr(shodan, "shodan_key", lambda: None)
    monkeypatch.setattr(shodan.net, "get_json", fake_json)
    monkeypatch.setattr(shodan.net, "get", no_get)
    answer = shodan.host("8.8.8.8")
    assert calls and calls[0][0] == "https://internetdb.shodan.io/8.8.8.8"
    assert answer["summary"][0] == ["Source", "InternetDB (no Shodan key) — open ports, hostnames and known CVEs only"]
    assert answer["sources"] == ["Shodan InternetDB (internetdb.shodan.io, free, no key)"]


def test_search_without_key_is_refused(monkeypatch):
    monkeypatch.setattr(shodan, "shodan_key", lambda: None)
    code, message = status_of(lambda: shodan.shodan_search("product:mongodb"))
    assert code == 400 and "SHODAN_API_KEY" in message


def test_key_never_leaks_in_errors_or_scrub(monkeypatch):
    def fake_get(url, **kwargs):
        return FakeResponse(401, {"error": "Invalid API key: test-key (key=test-key)"})

    monkeypatch.setattr(shodan, "shodan_key", lambda: "test-key")
    monkeypatch.setattr(shodan.net, "get", fake_get)
    code, message = status_of(lambda: shodan.host("8.8.8.8"))
    assert code == 401
    assert "Invalid API key" in message
    assert "test-key" not in message and "key=" not in message
    assert "***" in message

    scrubbed = shodan.scrub("https://api.shodan.io/shodan/host/8.8.8.8?key=test-key", "test-key")
    assert scrubbed == "https://api.shodan.io/…"
    assert "test-key" not in scrubbed and "key=" not in scrubbed


def test_domain_target_resolves_through_recon_dns(monkeypatch):
    monkeypatch.setattr(recon, "dns", lambda domain: {
        "target": domain, "summary": [], "sources": [],
        "result": {"records": {"A": ["93.184.215.14"]}},
    })
    assert shodan.target_ip("example.com") == "93.184.215.14"

    monkeypatch.setattr(recon, "dns", lambda domain: {
        "target": domain, "summary": [], "sources": [],
        "result": {"records": {"A": [], "AAAA": ["2606:4700:4700::1111"]}},
    })
    assert shodan.target_ip("example.com") == "2606:4700:4700::1111"

    monkeypatch.setattr(recon, "dns", lambda domain: {
        "target": domain, "summary": [], "sources": [],
        "result": {"records": {"A": ["10.0.0.1"]}},
    })
    code, message = status_of(lambda: shodan.target_ip("example.com"))
    assert code == 400 and "private" in message and "example.com" in message

    monkeypatch.setattr(recon, "dns", lambda domain: {
        "target": domain, "summary": [], "sources": [],
        "result": {"records": {"A": [], "AAAA": []}},
    })
    code, message = status_of(lambda: shodan.target_ip("example.com"))
    assert code == 404 and "no A or AAAA" in message


def test_private_and_invalid_hosts_are_refused_before_any_request(monkeypatch):
    def no_request(*args, **kwargs):
        raise AssertionError("request made for a refused target")

    monkeypatch.setattr(shodan.net, "get", no_request)
    monkeypatch.setattr(shodan.net, "get_json", no_request)
    for target in ("127.0.0.1", "10.0.0.1", "localhost"):
        code, message = status_of(lambda target=target: shodan.host(target))
        assert code == 400 and message.endswith("."), target


def test_shodan_key_reads_secret_scope(monkeypatch):
    agent = types.ModuleType("agent")
    scope = types.ModuleType("agent.secret_scope")
    agent.secret_scope = scope
    monkeypatch.setitem(sys.modules, "agent", agent)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", scope)

    scope.get_secret = lambda name: "  test-key  " if name == "SHODAN_API_KEY" else None
    assert shodan.shodan_key() == "test-key"

    scope.get_secret = lambda name: ""
    assert shodan.shodan_key() is None

    monkeypatch.setitem(sys.modules, "agent", None)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", None)
    assert shodan.shodan_key() is None


def test_recon_wiring_and_caches():
    assert "shodan" in recon.KINDS and "shodan_search" in recon.KINDS
    assert recon._RUNNERS["shodan"] is shodan.host
    assert recon._RUNNERS["shodan_search"] is shodan.shodan_search
    assert recon._caches["shodan"].ttl == 24 * 3600
    assert recon._caches["shodan_search"].ttl == 3600


def test_tool_schema_lists_both_kinds():
    enum = tools.SCHEMAS["osint_recon"]["parameters"]["properties"]["kind"]["enum"]
    assert enum == list(recon.KINDS)
    assert "shodan" in enum and "shodan_search" in enum
