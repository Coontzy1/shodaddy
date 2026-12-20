from __future__ import annotations

import ipaddress
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import shodan

from shodaddy.color import bcyan, bgreen, byellow, cyan, dim, green, red, yellow
from shodaddy.dorks import SSL_PIVOTS, TIER1, TIER2
from shodaddy.models import (
    DnsInfo,
    DorkHit,
    HostInfo,
    PortInfo,
    SslInfo,
    Subdomain,
)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


_rate_lock = threading.Lock()
_last_call = {"t": 0.0}

def _throttle():
    with _rate_lock:
        now = time.monotonic()
        elapsed = now - _last_call["t"]
        if elapsed < 1.1:
            time.sleep(1.1 - elapsed)
        _last_call["t"] = time.monotonic()


def _shodan_retry(fn, *args, max_retries=4, **kwargs):
    for attempt in range(max_retries + 1):
        try:
            _throttle()
            return fn(*args, **kwargs)
        except shodan.APIError as e:
            if "rate limit" in str(e).lower() and attempt < max_retries:
                wait = 2 ** attempt
                time.sleep(wait)
                continue
            raise


def resolve_api_key(key_arg: str | None) -> str:
    if key_arg:
        return key_arg.strip()

    env = os.environ.get("SHODAN_API_KEY", "").strip()
    if env:
        return env

    raise FileNotFoundError(
        "No Shodan API key found. "
        "Provide one with -k / --api-key or set SHODAN_API_KEY env var."
    )


def _is_ip(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        return False


def resolve_targets(api: shodan.Shodan, targets: list[str]) -> list[str]:
    ips: list[str] = []
    hostnames: list[str] = []

    for t in targets:
        try:
            addr = ipaddress.ip_address(t)
            ips.append(str(addr))
            continue
        except ValueError:
            pass
        try:
            net = ipaddress.ip_network(t, strict=False)
            if net.prefixlen == net.max_prefixlen:
                ips.append(str(net.network_address))
            elif net.num_addresses > 1024:
                _err(f"{red('[!]')} Skipping {green(t)} — expands to {byellow(str(net.num_addresses))} IPs (max 1024)")
            else:
                expanded = [str(h) for h in net.hosts()]
                _err(f"    Expanding {green(t)} → {byellow(str(len(expanded)))} IPs")
                ips.extend(expanded)
            continue
        except ValueError:
            pass
        hostnames.append(t)

    if hostnames:
        _err(f"{bcyan('[*]')} Resolving {byellow(str(len(hostnames)))} hostname(s) via DNS...")
        import socket
        for hostname in hostnames:
            try:
                results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
                seen_ips: set[str] = set()
                for _, _, _, _, addr in results:
                    ip = addr[0]
                    if ip not in seen_ips:
                        seen_ips.add(ip)
                        ips.append(ip)
                        _err(f"    {dim(hostname)} -> {green(ip)}")
                if not seen_ips:
                    _err(f"    {dim(hostname)} -> {dim('no result')}")
            except socket.gaierror:
                _err(f"    {dim(hostname)} -> {red('resolve failed')}")

    seen: set[str] = set()
    unique: list[str] = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            unique.append(ip)
    return unique


def collect_dns(api: shodan.Shodan, domain: str) -> tuple[DnsInfo, list[Subdomain]]:
    dns = DnsInfo()
    subs: list[Subdomain] = []
    page = 1

    while True:
        try:
            info = _shodan_retry(api.dns.domain_info, domain, history=False, page=page)
        except shodan.APIError as e:
            _err(f"{red('[!]')} DNS enumeration error: {red(str(e))}")
            break

        for record in info.get("data", []):
            rtype = record.get("type", "")
            value = record.get("value", "")
            subdomain = record.get("subdomain", "")
            fqdn = f"{subdomain}.{domain}" if subdomain else domain

            if rtype == "NS":
                dns.ns.append(value)
            elif rtype == "MX":
                dns.mx.append(value)
            elif rtype == "TXT":
                dns.txt.append(value)

            subs.append(Subdomain(
                name=subdomain or "@",
                fqdn=fqdn,
                record_type=rtype,
                value=value,
            ))

        if page == 1:
            _err(f"    Found {byellow(str(len(info.get('subdomains', []))))} subdomain(s)")

        if not info.get("more", False):
            break
        page += 1
        _err(f"    Fetching page {page}...")

    _err(f"    {byellow(str(len(subs)))} total DNS records")
    return dns, subs


def dedupe_ips(subdomains: list[Subdomain]) -> list[str]:
    seen: set[str] = set()
    ips: list[str] = []
    for sub in subdomains:
        if sub.record_type in ("A", "AAAA") and sub.value not in seen:
            seen.add(sub.value)
            ips.append(sub.value)
    return ips


def _parse_host(raw: dict) -> HostInfo:
    vulns_raw = raw.get("vulns", [])
    if isinstance(vulns_raw, dict):
        vulns_raw = list(vulns_raw.keys())

    host = HostInfo(
        ip=raw.get("ip_str", ""),
        hostnames=raw.get("hostnames", []),
        org=raw.get("org", ""),
        asn=raw.get("asn", ""),
        isp=raw.get("isp", ""),
        city=raw.get("city", "") or "",
        country=raw.get("country_name", "") or "",
        os=raw.get("os"),
        tags=raw.get("tags", []),
        last_update=raw.get("last_update", ""),
        vulns=vulns_raw or [],
    )

    for svc in raw.get("data", []):
        port_info = _parse_port(svc)
        host.ports.append(port_info)

    host.ports.sort(key=lambda p: p.port)
    return host


def _parse_port(svc: dict) -> PortInfo:
    ssl_info = None
    ssl_raw = svc.get("ssl")
    if ssl_raw:
        cert = ssl_raw.get("cert", {})
        subject = cert.get("subject", {})
        issuer = cert.get("issuer", {})

        sans: list[str] = []
        for ext in cert.get("extensions", []):
            if ext.get("name") == "subjectAltName":
                data = ext.get("data", "")
                if isinstance(data, list):
                    sans = [str(v) for v in data]
                else:
                    for val in data.replace("DNS:", "").replace("IP:", "").split(", "):
                        val = val.strip()
                        if val:
                            sans.append(val)

        versions_raw = ssl_raw.get("versions", [])
        versions = [v for v in versions_raw if not v.startswith("-")]

        issuer_parts = []
        if issuer.get("O"):
            issuer_parts.append(issuer["O"])
        if issuer.get("CN"):
            issuer_parts.append(issuer["CN"])

        ssl_info = SslInfo(
            subject_cn=subject.get("CN", ""),
            issuer=", ".join(issuer_parts) if issuer_parts else "",
            sans=sans,
            fingerprint=cert.get("fingerprint", {}).get("sha256", ""),
            jarm=ssl_raw.get("jarm"),
            versions=versions,
            expired=cert.get("expired", False),
            not_after=cert.get("expires", ""),
        )

    banner = svc.get("data", "")
    banner_snippet = banner[:200] if banner else None

    http = svc.get("http")
    http_title = None
    http_status = None
    http_server = None
    if http:
        http_title = (http.get("title") or "").strip() or None
        http_status = http.get("status")
        http_server = http.get("server")

    return PortInfo(
        port=svc.get("port", 0),
        protocol=svc.get("transport", "tcp"),
        service=svc.get("_shodan", {}).get("module", ""),
        product=svc.get("product"),
        version=svc.get("version"),
        cpes=(svc.get("cpe23", []) or svc.get("cpe", []) or []),
        banner_snippet=banner_snippet,
        ssl=ssl_info,
        http_title=http_title,
        http_status=http_status,
        http_server=http_server,
    )


def collect_hosts(
    api: shodan.Shodan,
    ips: list[str],
    concurrency: int = 3,
) -> dict[str, HostInfo]:
    total = len(ips)
    _err(f"{bcyan('[*]')} Looking up {byellow(str(total))} host(s) on Shodan...")
    results: dict[str, HostInfo] = {}
    counter = {"n": 0}
    counter_lock = threading.Lock()

    def lookup(ip: str) -> tuple[str, HostInfo | None]:
        try:
            raw = _shodan_retry(api.host, ip, minify=False)
            host = _parse_host(raw)
            with counter_lock:
                counter["n"] += 1
                n = counter["n"]
            _err(f"    {dim(f'[{n}/{total}]')} {green(ip)} — {byellow(str(len(host.ports)))} port(s)")
            return ip, host
        except shodan.APIError as e:
            with counter_lock:
                counter["n"] += 1
                n = counter["n"]
            msg = str(e)
            if "no information" in msg.lower():
                _err(f"    {dim(f'[{n}/{total}]')} {green(ip)} — {dim('no data')}")
            else:
                _err(f"    {dim(f'[{n}/{total}]')} {green(ip)} — {red(msg)}")
            return ip, None

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {pool.submit(lookup, ip): ip for ip in ips}
        for future in as_completed(futures):
            ip, host = future.result()
            if host:
                results[ip] = host

    return results


def run_ssl_pivots(
    api: shodan.Shodan,
    domain: str,
    known_ips: set[str] | None = None,
) -> tuple[list[str], int]:
    if known_ips is None:
        known_ips = set()

    _err(f"{bcyan('[*]')} Running SSL certificate pivots for {cyan(domain)}...")
    new_ips: list[str] = []
    credits = 0

    for i, (name, query_tpl) in enumerate(SSL_PIVOTS):
        query = query_tpl.format(domain=domain)
        try:
            before = len(new_ips)
            results = _shodan_retry(api.search, query, limit=100)
            credits += 1
            matches = results.get("matches", [])
            for match in matches:
                ip = match.get("ip_str", "")
                if ip and ip not in known_ips:
                    known_ips.add(ip)
                    new_ips.append(ip)
            pivot_new = len(new_ips) - before
            if matches:
                _err(f"    {cyan(name)}: {byellow(str(len(matches)))} hit(s), {byellow(str(pivot_new))} new IP(s)")
        except shodan.APIError as e:
            _err(f"    {cyan(name)}: {red('error')} — {red(str(e))}")

    cred_word = "credit" if credits == 1 else "credits"
    _err(f"    SSL pivots found {byellow(str(len(new_ips)))} new IPs ({yellow(str(credits))} {cred_word} used)")
    return new_ips, credits


def run_dorks(
    api: shodan.Shodan,
    domain: str,
    deep: bool = False,
    budget: int | None = None,
) -> tuple[list[DorkHit], int]:
    dorks = list(TIER1)
    if deep:
        dorks += list(TIER2)

    _err(f"{bcyan('[*]')} Running {byellow(str(len(dorks)))} dork(s) against {cyan(domain)}...")
    hits: list[DorkHit] = []
    credits = 0

    for i, (category, query_tpl) in enumerate(dorks):
        if budget is not None and credits >= budget:
            _err(f"    {yellow(f'Budget reached ({budget} credits), stopping dorks')}")
            break

        query = query_tpl.format(domain=domain)
        try:
            count_result = _shodan_retry(api.count, query)
            total = count_result.get("total", 0)

            if total > 0:
                results = _shodan_retry(api.search, query, limit=100)
                credits += 1
                matches = results.get("matches", [])
                hit = DorkHit(
                    category=category,
                    query=query,
                    count=total,
                    results=[
                        {
                            "ip": m.get("ip_str", ""),
                            "port": m.get("port", 0),
                            "hostnames": m.get("hostnames", []),
                            "product": m.get("product", ""),
                            "http_title": (m.get("http", {}) or {}).get("title", ""),
                        }
                        for m in matches
                    ],
                )
                hits.append(hit)
                _err(f"    {cyan(category)}: {byellow(str(total))} hit(s)")
            else:
                _err(f"    {cyan(category)}: {dim('0 hits')}")
        except shodan.APIError as e:
            _err(f"    {cyan(category)}: {red('error')} — {red(str(e))}")

    cat_word = "category" if len(hits) == 1 else "categories"
    cred_word = "credit" if credits == 1 else "credits"
    _err(f"    Dorks complete: {byellow(str(len(hits)))} {cat_word} with hits ({yellow(str(credits))} {cred_word} used)")
    return hits, credits
