"""Shodan recon lookups: host details, searches and the free InternetDB fallback.

Shodan accepts its optional API key only in the query string, so every error message built here is
scrubbed of the key and any ``key=`` URL before it is raised.
"""

from __future__ import annotations

import re
from typing import Any

from . import http as net
from .http import UpstreamError, parse_domain, parse_ip
from .parsers import number, text

SHODAN_HOST = "https://api.shodan.io/shodan/host/{ip}"
SHODAN_SEARCH = "https://api.shodan.io/shodan/host/search"
INTERNETDB = "https://internetdb.shodan.io/{ip}"
SHODAN_ENV = "SHODAN_API_KEY"
FACETS = "country,org,product,port,vuln"
MAX_MATCHES = 25
MAX_TOP_RESULTS = 15
MAX_SERVICES = 50
MAX_FACET_TOP = 5

_URL_KEY = re.compile(r"https?://\S*[?&]key=[^\s&]+")
_INLINE_KEY = re.compile(r"\bkey=[^\s&)\]]*", re.I)


def shodan_key() -> str | None:
    """The optional Shodan API key, read only through Hermes's secret scope (so each profile
    keeps its own key). Outside Hermes, or with no scope in this process, it behaves as unset."""
    try:
        from agent.secret_scope import get_secret
        value = get_secret(SHODAN_ENV)
    except Exception:
        value = None
    return value.strip() if isinstance(value, str) and value.strip() else None


def scrub(message: str, key: str | None) -> str:
    """Remove a Shodan API key and any ``key=`` query string from an error message."""
    if key:
        message = message.replace(key, "***")
    message = _URL_KEY.sub("https://api.shodan.io/…", message)
    message = _INLINE_KEY.sub("***", message)
    return message


def _response_json(response: Any, source: str) -> Any:
    try:
        return response.json(source)
    except TypeError:
        return response.json()


def _shodan_get(url: str, params: dict, key: str, source: str = "Shodan") -> Any:
    response = net.get(url, source=source, params={**params, "key": key},
                       ok_statuses=(200, 401, 403, 429))
    if response.status == 200:
        return _response_json(response, source)
    body = None
    try:
        body = _response_json(response, source)
    except Exception:
        body = None
    detail = text(body.get("error"), 200) if isinstance(body, dict) and isinstance(body.get("error"), str) else None
    if detail:
        message = f"Shodan refused the request: {detail}."
    else:
        message = f"Shodan refused the request (HTTP {response.status})."
    mapped = {401: 401, 403: 403, 429: 429}.get(response.status, 502)
    raise UpstreamError(mapped, scrub(message, key))


def target_ip(target: str) -> str:
    ip = parse_ip(target)
    if ip is not None:
        reason = net.blocked_reason(ip)
        if reason:
            raise UpstreamError(400, f"{ip} is {reason}; lookups only cover public addresses.")
        return str(ip)
    domain = parse_domain(target)
    if domain is None:
        raise UpstreamError(400, "That is not an IP address or domain name. Use IPv4 like 8.8.8.8, IPv6 like 2001:4860:4860::8888 or a name like example.com.")
    from . import recon
    answer = recon.dns(domain)
    body = answer.get("result") if isinstance(answer, dict) else None
    records = body.get("records") if isinstance(body, dict) else None
    if not isinstance(records, dict) and isinstance(answer, dict):
        records = answer.get("records")
    records = records if isinstance(records, dict) else {}
    addresses = records.get("A") or []
    if not addresses:
        addresses = records.get("AAAA") or []
    if not addresses:
        raise UpstreamError(404, f"{domain} has no A or AAAA record in DNS.")
    address = addresses[0] if isinstance(addresses, list) else None
    if not isinstance(address, str) or not address.strip():
        raise UpstreamError(404, f"{domain} has no A or AAAA record in DNS.")
    address = address.strip()
    reason = net.blocked_reason(address)
    if reason:
        raise UpstreamError(400, f"{domain} resolves to {reason} ({address}); lookups only cover public addresses.")
    return address


def _strings(value: Any, limit: int) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item.strip()][:limit]


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        raw = value.strip()
        if raw.lstrip("+-").isdigit():
            return int(raw)
    return None


def _ports(values: Any) -> list[int]:
    if not isinstance(values, list):
        return []
    return sorted({port for port in (_as_int(value) for value in values) if port is not None})


def _vulns(value: Any) -> list[str]:
    if isinstance(value, dict):
        items = list(value.keys())
    elif isinstance(value, list):
        items = value
    else:
        items = []
    return sorted(item for item in items if isinstance(item, str) and item.strip())[:100]


def _cpe(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str) and item.strip()][:10]
    return []


def _banner(item: dict) -> str | None:
    data = item.get("data")
    if not isinstance(data, str):
        return None
    collapsed = " ".join(data.split())
    return collapsed[:200] or None


def parse_host(raw: Any, ip: str) -> dict:
    if not isinstance(raw, dict):
        raise UpstreamError(502, "Shodan answered something unexpected.")
    entries = raw.get("data") if isinstance(raw.get("data"), list) else []
    entries = [item for item in entries if isinstance(item, dict)]
    raw_ports = raw.get("ports")
    ports = _ports(raw_ports) if isinstance(raw_ports, list) else _ports([item.get("port") for item in entries])
    services = []
    for item in entries:
        port = _as_int(item.get("port"))
        if port is None:
            continue
        shodan_info = item.get("_shodan") if isinstance(item.get("_shodan"), dict) else {}
        services.append({
            "port": port,
            "transport": text(item.get("transport"), 12) or "tcp",
            "product": text(item.get("product"), 120),
            "version": text(item.get("version"), 80),
            "module": text(shodan_info.get("module"), 80),
            "cpe": _cpe(item.get("cpe")),
            "banner": _banner(item),
        })
    services.sort(key=lambda service: service["port"])
    return {
        "ip": text(raw.get("ip_str"), 80) or ip,
        "org": text(raw.get("org"), 120),
        "isp": text(raw.get("isp"), 120),
        "asn": text(raw.get("asn"), 20),
        "country": text(raw.get("country_name"), 80),
        "city": text(raw.get("city"), 80),
        "lat": number(raw.get("latitude"), -90, 90),
        "lon": number(raw.get("longitude"), -180, 180),
        "os": text(raw.get("os"), 80),
        "hostnames": _strings(raw.get("hostnames"), 50),
        "domains": _strings(raw.get("domains"), 50),
        "tags": _strings(raw.get("tags"), 20),
        "ports": ports,
        "services": services[:MAX_SERVICES],
        "vulns": _vulns(raw.get("vulns")),
        "last_update": raw.get("last_update") if isinstance(raw.get("last_update"), str) else None,
    }


def parse_internetdb(raw: Any, ip: str) -> dict:
    if not isinstance(raw, dict):
        raise UpstreamError(502, "Shodan InternetDB answered something unexpected.")
    return {
        "ip": text(raw.get("ip"), 80) or ip,
        "ports": _ports(raw.get("ports")),
        "hostnames": _strings(raw.get("hostnames"), 50),
        "cpes": _strings(raw.get("cpes"), 50),
        "tags": _strings(raw.get("tags"), 20),
        "vulns": _vulns(raw.get("vulns")),
    }


def parse_search(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise UpstreamError(502, "Shodan answered something unexpected.")
    facets = {}
    raw_facets = raw.get("facets")
    if isinstance(raw_facets, dict):
        for name, entries in raw_facets.items():
            if not isinstance(name, str) or not isinstance(entries, list):
                continue
            items = []
            for entry in entries:
                if not isinstance(entry, dict) or not isinstance(entry.get("value"), str):
                    continue
                count = int(number(entry.get("count"), 0) or 0)
                items.append({"value": entry["value"], "count": count})
            if items:
                items.sort(key=lambda entry: entry["count"], reverse=True)
                facets[name] = items[:MAX_FACET_TOP]
    matches = []
    raw_matches = raw.get("matches")
    if isinstance(raw_matches, list):
        for match in raw_matches:
            if not isinstance(match, dict):
                continue
            location = match.get("location") if isinstance(match.get("location"), dict) else {}
            matches.append({
                "ip": text(match.get("ip_str"), 80) or "",
                "port": _as_int(match.get("port")),
                "product": text(match.get("product"), 80),
                "version": text(match.get("version"), 40),
                "org": text(match.get("org"), 120),
                "country": text(location.get("country_name") or location.get("country_code"), 80),
                "city": text(location.get("city"), 80),
                "lat": number(location.get("latitude"), -90, 90),
                "lon": number(location.get("longitude"), -180, 180),
            })
            if len(matches) >= MAX_MATCHES:
                break
    return {
        "total": int(number(raw.get("total"), 0) or 0),
        "facets": facets,
        "matches": matches,
    }


def _add(rows: list[list[str]], label: str, value: Any) -> None:
    if value is None:
        return
    shown = str(value)
    if shown.strip():
        rows.append([label, shown])


def host_summary(result: dict, via_key: bool) -> list[list[str]]:
    rows: list[list[str]] = []
    if not via_key:
        rows.append(["Source", "InternetDB (no Shodan key) — open ports, hostnames and known CVEs only"])
        _add(rows, "IP", result.get("ip"))
        ports = result.get("ports") or []
        if ports:
            _add(rows, "Open ports", f"{len(ports)}: " + ", ".join(str(port) for port in ports[:20]))
        hostnames = result.get("hostnames") or []
        if hostnames:
            shown = ", ".join(hostnames[:8]) + (f" (+{len(hostnames) - 8} more)" if len(hostnames) > 8 else "")
            _add(rows, "Hostnames", shown)
        tags = result.get("tags") or []
        if tags:
            _add(rows, "Tags", ", ".join(tags))
        vulns = result.get("vulns") or []
        _add(rows, "CVEs", ", ".join(vulns[:10]) or "none seen")
        cpes = result.get("cpes") or []
        if cpes:
            _add(rows, "CPEs", ", ".join(cpes[:5]))
        return rows

    _add(rows, "IP", result.get("ip"))
    _add(rows, "Organisation", result.get("org"))
    _add(rows, "ISP", result.get("isp"))
    asn = result.get("asn")
    if asn:
        shown = str(asn)
        if shown.isdigit():
            shown = "AS" + shown
        _add(rows, "ASN", shown)
    place = ", ".join(value for value in (result.get("country"), result.get("city")) if value)
    if place:
        _add(rows, "Country/City", place)
    _add(rows, "OS", result.get("os"))
    hostnames = result.get("hostnames") or []
    if hostnames:
        shown = ", ".join(hostnames[:8]) + (f" (+{len(hostnames) - 8} more)" if len(hostnames) > 8 else "")
        _add(rows, "Hostnames", shown)
    domains = result.get("domains") or []
    if domains:
        _add(rows, "Domains", ", ".join(domains))
    tags = result.get("tags") or []
    if tags:
        _add(rows, "Tags", ", ".join(tags))
    ports = result.get("ports") or []
    if ports:
        _add(rows, "Open ports", f"{len(ports)}: " + ", ".join(str(port) for port in ports[:20]))
    services = result.get("services") or []
    if services:
        parts = []
        for service in services[:8]:
            bits = [f"{service.get('port')}/{service.get('transport') or 'tcp'}"]
            if service.get("product"):
                bits.append(str(service["product"]))
            if service.get("version"):
                bits.append(str(service["version"]))
            parts.append(" ".join(bits))
        shown = "; ".join(parts)
        if len(services) > 8:
            shown += f" (+{len(services) - 8} more)"
        _add(rows, "Services", shown)
    vulns = result.get("vulns") or []
    _add(rows, "CVEs", ", ".join(vulns[:10]) or "none seen")
    last_update = result.get("last_update")
    if isinstance(last_update, str) and last_update:
        _add(rows, "Last update", last_update[:19])
    return rows


def search_summary(result: dict, query: str) -> list[list[str]]:
    total = result.get("total") or 0
    rows = [["Query", query], ["Total matches", f"{total:,}"]]
    facets = result.get("facets") if isinstance(result.get("facets"), dict) else {}
    order = FACETS.split(",")
    names = [name for name in order if name in facets] + [name for name in facets if name not in order]
    for name in names:
        entries = facets.get(name) or []
        if not entries:
            continue
        rows.append([f"Facets · {name}", ", ".join(
            f"{entry['value']} ({entry['count']:,})" for entry in entries[:MAX_FACET_TOP])])
    matches = result.get("matches") or []
    if matches:
        parts = []
        for match in matches[:MAX_TOP_RESULTS]:
            item = f"{match.get('ip')}:{match.get('port')} {match.get('product') or 'unknown'}"
            if match.get("version"):
                item += " " + str(match["version"])
            item += f" — {match.get('org') or 'unknown org'}, {match.get('country') or 'unknown country'}"
            parts.append(item)
        rows.append(["Top results", "; ".join(parts)])
    return rows


def host(target: str) -> dict:
    ip = target_ip(target)
    key = shodan_key()
    if key:
        result = parse_host(_shodan_get(SHODAN_HOST.format(ip=ip), {}, key), ip)
        return {"target": ip, "summary": host_summary(result, True), "result": result,
                "sources": ["Shodan API (api.shodan.io)"]}
    raw = net.get_json(INTERNETDB.format(ip=ip), source="Shodan InternetDB")
    result = parse_internetdb(raw, ip)
    return {"target": ip, "summary": host_summary(result, False), "result": result,
            "sources": ["Shodan InternetDB (internetdb.shodan.io, free, no key)"]}


def shodan_search(query: str) -> dict:
    q = (query or "").strip()
    if not q:
        raise UpstreamError(400, "Give a Shodan query, like product:mongodb country:IN.")
    if len(q) > 300:
        raise UpstreamError(400, "That Shodan query is too long.")
    key = shodan_key()
    if key is None:
        raise UpstreamError(400, "Shodan search needs a Shodan API key: set SHODAN_API_KEY in OSINT Map's plugin settings in Hermes, then try again.")
    raw = _shodan_get(SHODAN_SEARCH, {"query": q, "facets": FACETS, "page": 1}, key)
    result = parse_search(raw)
    return {"target": q, "summary": search_summary(result, q), "result": result,
            "sources": ["Shodan API (api.shodan.io)"]}
