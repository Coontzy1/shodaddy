from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class ScanResult:
    scan_date: str = ""
    domain: str | None = None
    targets: list[str] = field(default_factory=list)
    hosts: dict[str, HostInfo] = field(default_factory=dict)
    port_map: dict[int, list[PortEntry]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    dork_hits: list[DorkHit] = field(default_factory=list)
    subdomains: list[Subdomain] = field(default_factory=list)
    dns: DnsInfo | None = None
    credits_used: int = 0
    credits_remaining: int | None = None
    mode: str = "default"


@dataclass
class HostInfo:
    ip: str = ""
    hostnames: list[str] = field(default_factory=list)
    org: str = ""
    asn: str = ""
    isp: str = ""
    city: str = ""
    country: str = ""
    os: str | None = None
    ports: list[PortInfo] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    last_update: str = ""
    vulns: list[str] = field(default_factory=list)


@dataclass
class PortInfo:
    port: int = 0
    protocol: str = "tcp"
    service: str = ""
    product: str | None = None
    version: str | None = None
    cpes: list[str] = field(default_factory=list)
    banner_snippet: str | None = None
    ssl: SslInfo | None = None
    http_title: str | None = None
    http_status: int | None = None
    http_server: str | None = None


@dataclass
class SslInfo:
    subject_cn: str = ""
    issuer: str = ""
    sans: list[str] = field(default_factory=list)
    fingerprint: str = ""
    jarm: str | None = None
    versions: list[str] = field(default_factory=list)
    expired: bool = False
    not_after: str = ""


@dataclass
class PortEntry:
    ip: str = ""
    hostname: str = ""
    port: int = 0
    protocol: str = "tcp"
    service: str = ""
    product: str | None = None
    version: str | None = None


@dataclass
class Finding:
    severity: str = "info"
    title: str = ""
    description: str = ""
    affected: list[str] = field(default_factory=list)


@dataclass
class DorkHit:
    category: str = ""
    query: str = ""
    count: int = 0
    results: list[dict] = field(default_factory=list)


@dataclass
class Subdomain:
    name: str = ""
    fqdn: str = ""
    record_type: str = ""
    value: str = ""


@dataclass
class CveEntry:
    cve_id: str = ""
    severity: str = "medium"
    description: str = ""
    cvss: float = 0.0
    version_match: str = "possible"


@dataclass
class DnsInfo:
    ns: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
