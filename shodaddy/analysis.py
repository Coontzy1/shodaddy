from __future__ import annotations

from shodaddy.cves import lookup_cves
from shodaddy.models import (
    Finding,
    HostInfo,
    PortEntry,
    ScanResult,
    Subdomain,
)

SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}

CLOUD_PROVIDERS = {
    "AS16509": "AWS",
    "AS14618": "AWS",
    "AS8075": "Azure",
    "AS15169": "GCP",
    "AS14061": "DigitalOcean",
    "AS13335": "Cloudflare",
    "AS20940": "Akamai",
    "AS54113": "Fastly",
    "AS13238": "Yandex Cloud",
    "AS396982": "Google Cloud",
}

CDN_ASNS = {
    "AS13335", "AS209242", "AS132892",   # Cloudflare
    "AS20940", "AS16625", "AS63949",     # Akamai
    "AS54113",                           # Fastly
}

RISKY_PORTS = {
    111: ("high", "rpcbind"),
    445: ("high", "SMB"),
    3389: ("high", "RDP"),
    6379: ("high", "Redis"),
    27017: ("high", "MongoDB"),
    9200: ("medium", "Elasticsearch"),
    5432: ("medium", "PostgreSQL"),
    3306: ("medium", "MySQL"),
    11211: ("medium", "Memcached"),
    2379: ("high", "etcd"),
    5900: ("high", "VNC"),
    6443: ("medium", "Kubernetes API"),
    10250: ("medium", "Kubelet"),
    8500: ("medium", "Consul"),
    2181: ("medium", "ZooKeeper"),
}

DEFAULT_PAGES = [
    "Welcome to nginx",
    "Apache2 Ubuntu Default",
    "Apache2 Debian Default",
    "IIS Windows Server",
    "It works!",
    "Test Page for the HTTP Server",
    "Welcome to OpenResty",
    "Congratulations",
]

KNOWN_PRODUCTS = {
    "nextcloud": "Nextcloud",
    "velociraptor": "Velociraptor",
    "globalprotect": "GlobalProtect VPN",
    "global-protect": "GlobalProtect VPN",
    "jenkins": "Jenkins",
    "gitlab": "GitLab",
    "grafana": "Grafana",
    "kibana": "Kibana",
    "splunk": "Splunk",
    "elasticsearch": "Elasticsearch",
    "sonarqube": "SonarQube",
    "rabbitmq": "RabbitMQ",
    "prometheus": "Prometheus",
    "minio": "MinIO",
    "phpmyadmin": "phpMyAdmin",
    "adminer": "Adminer",
    "mongo express": "Mongo Express",
    "portainer": "Portainer",
    "traefik": "Traefik",
    "consul": "Consul",
    "vault": "Vault",
    "gitea": "Gitea",
    "jira": "Jira",
    "confluence": "Confluence",
    "webmin": "Webmin",
    "cockpit": "Cockpit",
}

DEV_STAGING_KEYWORDS = [
    "dev", "stage", "staging", "test", "demo", "uat", "qa",
    "sandbox", "internal", "intranet", "canary", "preprod",
    "pre-prod", "debug", "alpha", "beta",
]


def aggregate_ports(hosts: dict[str, HostInfo]) -> dict[int, list[PortEntry]]:
    port_map: dict[int, list[PortEntry]] = {}
    for ip, host in hosts.items():
        primary_hostname = host.hostnames[0] if host.hostnames else ip
        for p in host.ports:
            entry = PortEntry(
                ip=ip,
                hostname=primary_hostname,
                port=p.port,
                protocol=p.protocol,
                service=p.service,
                product=p.product,
                version=p.version,
            )
            port_map.setdefault(p.port, []).append(entry)
    return dict(sorted(port_map.items()))


CDN_PRODUCTS = {"akamighost", "cloudfront httpd", "cloudfront", "aws elb"}

def _is_cdn(host: HostInfo) -> bool:
    if host.asn in CDN_ASNS:
        return True
    for p in host.ports:
        if p.product and p.product.lower() in CDN_PRODUCTS:
            return True
    return False


def detect_interesting(hosts: dict[str, HostInfo]) -> list[Finding]:
    findings: list[Finding] = []

    for ip, host in hosts.items():
        label = host.hostnames[0] if host.hostnames else ip
        cdn = _is_cdn(host)

        # Shared hosting (skip on CDN — every CDN IP has thousands of tenants)
        if len(host.hostnames) > 1 and not cdn:
            findings.append(Finding(
                severity="info",
                title="Shared hosting",
                description=f"{len(host.hostnames)} hostnames on one IP: {', '.join(host.hostnames)}",
                affected=[ip],
            ))

        for p in host.ports:
            # SSH exposed
            if p.port == 22:
                ver = f" ({p.product}{' ' + p.version if p.version else ''})" if p.product else ""
                findings.append(Finding(
                    severity="info",
                    title="SSH exposed",
                    description=f"SSH on {label}:{p.port}{ver}",
                    affected=[ip],
                ))

            # Risky ports
            risky_name = None
            if p.port in RISKY_PORTS:
                sev, risky_name = RISKY_PORTS[p.port]
                findings.append(Finding(
                    severity=sev,
                    title=f"{risky_name} exposed (port {p.port})",
                    description=f"{risky_name} on {label}:{p.port}",
                    affected=[ip],
                ))

            # Default web pages (skip CDN — edge nodes show defaults for unconfigured sites)
            if not cdn and p.http_title:
                for default in DEFAULT_PAGES:
                    if default.lower() in p.http_title.lower():
                        findings.append(Finding(
                            severity="medium",
                            title="Default web page",
                            description=f'Default page on {label}:{p.port} — "{p.http_title}"',
                            affected=[ip],
                        ))
                        break

            # Known products (skip if already covered by risky port)
            matched_product = _match_known_product(p)
            if matched_product and not (risky_name and risky_name.lower() in matched_product.lower()):
                findings.append(Finding(
                    severity="medium",
                    title=f"{matched_product} exposed",
                    description=f"{matched_product} on {label}:{p.port}"
                                + (f' — "{p.http_title}"' if p.http_title else ""),
                    affected=[ip],
                ))

            # Login pages (only if not already caught as known product, skip CDN)
            if not matched_product and not cdn and p.http_title:
                title_lower = p.http_title.lower()
                if any(kw in title_lower for kw in ("login", "sign in", "log in")):
                    findings.append(Finding(
                        severity="info",
                        title="Login page exposed",
                        description=f'Login on {label}:{p.port} — "{p.http_title}"',
                        affected=[ip],
                    ))

            # Expired SSL (skip CDN — edge certs are managed by the CDN)
            if not cdn and p.ssl and p.ssl.expired:
                findings.append(Finding(
                    severity="medium",
                    title="Expired SSL certificate",
                    description=f"Cert for {p.ssl.subject_cn} on {label}:{p.port} expired {p.ssl.not_after}",
                    affected=[ip],
                ))

            # Cert / hostname mismatch — staging cert on prod
            if p.ssl and p.ssl.subject_cn:
                cn_lower = p.ssl.subject_cn.lower()
                for hostname in host.hostnames:
                    hn_lower = hostname.lower()
                    has_dev_in_cn = any(kw in cn_lower for kw in ("stage", "dev", "test", "demo"))
                    has_dev_in_hn = any(kw in hn_lower for kw in ("stage", "dev", "test", "demo"))
                    if has_dev_in_cn and not has_dev_in_hn:
                        findings.append(Finding(
                            severity="high",
                            title="Staging/dev cert on production host",
                            description=f"{hostname} serves cert for {p.ssl.subject_cn}",
                            affected=[ip],
                        ))
                        break

            # HTTP without redirect (skip CDN — edge nodes handle redirects differently)
            if not cdn and p.port == 80 and p.http_status and p.http_status not in (301, 302, 307, 308):
                findings.append(Finding(
                    severity="info",
                    title="HTTP without redirect to HTTPS",
                    description=f"Port 80 on {label} returns {p.http_status} instead of a redirect",
                    affected=[ip],
                ))

    return findings


def _match_known_product(p) -> str | None:
    search_fields = []
    if p.product:
        search_fields.append(p.product.lower())
    if p.http_title:
        search_fields.append(p.http_title.lower())
    if p.service:
        search_fields.append(p.service.lower())

    combined = " ".join(search_fields)
    for keyword, name in KNOWN_PRODUCTS.items():
        if keyword in combined:
            return name
    return None


def detect_infra_groups(hosts: dict[str, HostInfo]) -> list[Finding]:
    findings: list[Finding] = []

    # Group by ASN to identify CDN clusters
    by_asn: dict[str, list[str]] = {}
    for ip, host in hosts.items():
        if host.asn:
            by_asn.setdefault(host.asn, []).append(ip)

    # Collect CDN IPs to exclude from org grouping
    cdn_ips: set[str] = set()
    for ip, host in hosts.items():
        if _is_cdn(host):
            cdn_ips.add(ip)

    by_org: dict[str, list[str]] = {}
    for ip, host in hosts.items():
        if ip in cdn_ips:
            continue
        org = host.org or "Unknown"
        by_org.setdefault(org, []).append(ip)

    for org, ips in by_org.items():
        if len(ips) < 5:
            continue

        sample_host = hosts[ips[0]]
        provider = CLOUD_PROVIDERS.get(sample_host.asn, "")
        provider_note = f" ({provider})" if provider else ""

        findings.append(Finding(
            severity="info",
            title=f"{len(ips)} hosts at {org}{provider_note}",
            description=f"IPs: {', '.join(sorted(ips))}",
            affected=ips,
        ))

    # Detect /24 clusters (IPv4 only)
    subnets: dict[str, list[str]] = {}
    for ip in hosts:
        if ":" in ip:
            continue
        parts = ip.split(".")
        if len(parts) == 4:
            subnet = ".".join(parts[:3]) + ".0/24"
            subnets.setdefault(subnet, []).append(ip)

    for subnet, ips in subnets.items():
        if len(ips) < 3:
            continue
        if all(_is_cdn(hosts[ip]) for ip in ips):
            continue
        findings.append(Finding(
            severity="info",
            title=f"{len(ips)} hosts in {subnet}",
            description=f"Same /24: {', '.join(sorted(ips))}",
            affected=ips,
        ))

    return findings


def detect_dev_staging(subdomains: list[Subdomain]) -> list[Finding]:
    hits: list[str] = []
    for sub in subdomains:
        name_lower = sub.name.lower()
        if any(kw in name_lower for kw in DEV_STAGING_KEYWORDS):
            hits.append(sub.fqdn)

    if not hits:
        return []

    return [Finding(
        severity="info",
        title=f"{len(hits)} dev/staging/test subdomains in public DNS",
        description=", ".join(sorted(set(hits))),
        affected=sorted(set(hits)),
    )]


def detect_cves(hosts: dict[str, HostInfo]) -> list[Finding]:
    findings: list[Finding] = []
    for ip, host in hosts.items():
        if _is_cdn(host):
            continue
        label = host.hostnames[0] if host.hostnames else ip
        for p in host.ports:
            sources = []
            if p.product:
                sources.append(p.product)
            if p.service and p.service.lower() not in ("http", "https", "tcp", "udp"):
                sources.append(p.service)
            seen_cves: set[str] = set()
            for src in sources:
                hits = lookup_cves(src, p.version)
                for h in hits:
                    if h["cve_id"] in seen_cves:
                        continue
                    seen_cves.add(h["cve_id"])
                    if h["cvss"] >= 9.0:
                        sev = "high"
                    elif h["cvss"] >= 7.0:
                        sev = "medium"
                    else:
                        sev = "info"
                    ver_str = f" {p.version}" if p.version else ""
                    match_note = "confirmed" if h["version_match"] == "confirmed" else "version unknown"
                    findings.append(Finding(
                        severity=sev,
                        title=f"{h['cve_id']}: {h['description']}",
                        description=f"{src}{ver_str} on {label}:{p.port} — CVSS {h['cvss']} ({match_note})",
                        affected=[ip],
                    ))
                if hits:
                    break
    return findings


def run_analysis(result: ScanResult) -> list[Finding]:
    findings: list[Finding] = []
    findings += detect_interesting(result.hosts)
    findings += detect_cves(result.hosts)
    findings += detect_infra_groups(result.hosts)
    if result.subdomains:
        findings += detect_dev_staging(result.subdomains)

    # Summarize CDN hosts that had findings suppressed
    cdn_ips: list[str] = []
    cdn_providers: set[str] = set()
    for ip, host in result.hosts.items():
        if _is_cdn(host):
            cdn_ips.append(ip)
            provider = CLOUD_PROVIDERS.get(host.asn, host.org or "CDN")
            cdn_providers.add(provider)
    if cdn_ips:
        providers_str = ", ".join(sorted(cdn_providers))
        findings.append(Finding(
            severity="info",
            title=f"{len(cdn_ips)} hosts on CDN infrastructure ({providers_str})",
            description="Shared-IP noise findings suppressed for these CDN edge nodes",
            affected=sorted(cdn_ips),
        ))

    # Dedupe by (title, affected) so same finding on different hosts survives
    seen: set[tuple[str, ...]] = set()
    deduped: list[Finding] = []
    for f in findings:
        key = (" ".join(f.title.split()), *sorted(f.affected))
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    deduped.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return deduped
