from __future__ import annotations


def _parse_ver(v: str) -> tuple[int, ...]:
    parts: list[int] = []
    for s in v.split("."):
        digits = ""
        for c in s:
            if c.isdigit():
                digits += c
            else:
                break
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def _ver_lt(a: str, b: str) -> bool:
    return _parse_ver(a) < _parse_ver(b)


def _ver_le(a: str, b: str) -> bool:
    return _parse_ver(a) <= _parse_ver(b)


def _ver_in(version: str, low: str | None, high: str) -> bool:
    if low and _ver_lt(version, low):
        return False
    return _ver_le(version, high)


def _ver_valid(v: str) -> bool:
    v = v.lstrip("vV")
    return bool(v) and v[0].isdigit()


CVE_DATABASE: dict[str, list[dict]] = {
    "nginx": [
        {
            "cve_id": "CVE-2025-23419",
            "severity": "medium",
            "description": "TLS session reuse bypass via SNI mismatch",
            "cvss": 5.3,
            "affected": lambda v: _ver_in(v, "0.6.7", "1.26.3") or _ver_in(v, "1.27.0", "1.27.4"),
        },
        {
            "cve_id": "CVE-2024-7347",
            "severity": "medium",
            "description": "mp4 module buffer over-read via crafted mp4 file",
            "cvss": 4.7,
            "affected": lambda v: _ver_in(v, "1.5.13", "1.26.2") or _ver_in(v, "1.27.0", "1.27.1"),
        },
        {
            "cve_id": "CVE-2024-24989",
            "severity": "critical",
            "description": "NGINX HTTP/3 QUIC NULL pointer dereference crash",
            "cvss": 7.5,
            "affected": lambda v: _ver_in(v, "1.25.0", "1.25.4"),
        },
        {
            "cve_id": "CVE-2024-24990",
            "severity": "critical",
            "description": "NGINX HTTP/3 QUIC use-after-free on idle connections",
            "cvss": 7.5,
            "affected": lambda v: _ver_in(v, "1.25.0", "1.25.4"),
        },
        {
            "cve_id": "CVE-2023-44487",
            "severity": "high",
            "description": "HTTP/2 Rapid Reset DDoS (all servers)",
            "cvss": 7.5,
            "affected": lambda v: _ver_lt(v, "1.25.3"),
        },
    ],
    "apache": [
        {
            "cve_id": "CVE-2024-38476",
            "severity": "critical",
            "description": "Apache httpd SSRF via crafted backend response headers",
            "cvss": 9.8,
            "affected": lambda v: _ver_in(v, "2.4.0", "2.4.59"),
        },
        {
            "cve_id": "CVE-2024-27316",
            "severity": "high",
            "description": "HTTP/2 CONTINUATION frames memory exhaustion DoS",
            "cvss": 7.5,
            "affected": lambda v: _ver_in(v, "2.4.17", "2.4.58"),
        },
        {
            "cve_id": "CVE-2023-25690",
            "severity": "critical",
            "description": "mod_proxy HTTP request smuggling",
            "cvss": 9.8,
            "affected": lambda v: _ver_in(v, "2.4.0", "2.4.55"),
        },
        {
            "cve_id": "CVE-2024-40725",
            "severity": "medium",
            "description": "Source code disclosure via AddType/AddHandler with handlers-map",
            "cvss": 5.3,
            "affected": lambda v: _ver_in(v, "2.4.60", "2.4.61"),
        },
        {
            "cve_id": "CVE-2023-43622",
            "severity": "high",
            "description": "HTTP/2 stream zero window size DoS",
            "cvss": 7.5,
            "affected": lambda v: _ver_in(v, "2.4.55", "2.4.57"),
        },
    ],
    "openssh": [
        {
            "cve_id": "CVE-2024-6387",
            "severity": "critical",
            "description": "regreSSHion: pre-auth RCE via race condition in signal handler",
            "cvss": 8.1,
            "affected": lambda v: _ver_in(v, "8.5", "9.7"),
        },
        {
            "cve_id": "CVE-2023-51385",
            "severity": "medium",
            "description": "OS command injection via ProxyCommand/ProxyJump with shell metacharacters",
            "cvss": 6.5,
            "affected": lambda v: _ver_lt(v, "9.6"),
        },
        {
            "cve_id": "CVE-2023-48795",
            "severity": "medium",
            "description": "Terrapin: SSH handshake prefix truncation attack",
            "cvss": 5.9,
            "affected": lambda v: _ver_lt(v, "9.6"),
        },
        {
            "cve_id": "CVE-2024-6409",
            "severity": "high",
            "description": "Race condition in privsep child signal handling",
            "cvss": 7.0,
            "affected": lambda v: _ver_in(v, "8.7", "8.8") or _ver_in(v, "9.6", "9.7"),
        },
    ],
    "jenkins": [
        {
            "cve_id": "CVE-2024-23897",
            "severity": "critical",
            "description": "Pre-auth arbitrary file read via CLI args4j parser",
            "cvss": 9.8,
            "affected": lambda v: _ver_le(v, "2.441"),
        },
        {
            "cve_id": "CVE-2024-43044",
            "severity": "critical",
            "description": "Pre-auth RCE via agent-to-controller file read and classloader",
            "cvss": 9.8,
            "affected": lambda v: _ver_le(v, "2.470"),
        },
        {
            "cve_id": "CVE-2023-27898",
            "severity": "critical",
            "description": "Stored XSS via plugin manager leading to RCE",
            "cvss": 9.8,
            "affected": lambda v: _ver_le(v, "2.393"),
        },
    ],
    "elasticsearch": [
        {
            "cve_id": "CVE-2023-31419",
            "severity": "high",
            "description": "StackOverflow DoS via crafted _search API query",
            "cvss": 7.5,
            "affected": lambda v: _ver_in(v, "7.0.0", "7.17.13") or _ver_in(v, "8.0.0", "8.9.1"),
        },
        {
            "cve_id": "CVE-2023-46674",
            "severity": "high",
            "description": "Pre-auth SSRF via snapshot repo URLs",
            "cvss": 8.6,
            "affected": lambda v: _ver_in(v, "8.0.0", "8.11.1"),
        },
        {
            "cve_id": "CVE-2024-23450",
            "severity": "medium",
            "description": "Circuit breaker bypass via deeply nested aggregations DoS",
            "cvss": 6.5,
            "affected": lambda v: _ver_in(v, "7.0.0", "7.17.19") or _ver_in(v, "8.0.0", "8.13.0"),
        },
    ],
    "vault": [
        {
            "cve_id": "CVE-2023-24999",
            "severity": "high",
            "description": "PKI issuer denied policy bypass for authenticated users",
            "cvss": 8.1,
            "affected": lambda v: _ver_in(v, "1.12.0", "1.12.3") or _ver_in(v, "1.13.0", "1.13.0"),
        },
        {
            "cve_id": "CVE-2024-2048",
            "severity": "critical",
            "description": "TLS cert auth bypass via non-CA issuer in trust chain",
            "cvss": 9.8,
            "affected": lambda v: _ver_in(v, "1.14.0", "1.14.9") or _ver_in(v, "1.15.0", "1.15.5"),
        },
        {
            "cve_id": "CVE-2023-3462",
            "severity": "medium",
            "description": "LDAP auth username enumeration via response timing",
            "cvss": 5.3,
            "affected": lambda v: _ver_lt(v, "1.14.1"),
        },
    ],
    "goanywhere": [
        {
            "cve_id": "CVE-2023-0669",
            "severity": "critical",
            "description": "Pre-auth RCE via deserialization in License Response Servlet",
            "cvss": 9.8,
            "affected": lambda v: _ver_lt(v, "7.1.2"),
        },
        {
            "cve_id": "CVE-2024-0204",
            "severity": "critical",
            "description": "Pre-auth admin account creation via path traversal",
            "cvss": 9.8,
            "affected": lambda v: _ver_lt(v, "7.4.1"),
        },
    ],
    "nextcloud": [
        {
            "cve_id": "CVE-2024-22403",
            "severity": "medium",
            "description": "Session tokens not revoked on password change",
            "cvss": 6.5,
            "affected": lambda v: _ver_in(v, "26.0.0", "26.0.12") or _ver_in(v, "27.0.0", "27.1.6"),
        },
        {
            "cve_id": "CVE-2023-48306",
            "severity": "critical",
            "description": "SSRF via DNS rebinding to access internal services",
            "cvss": 9.8,
            "affected": lambda v: _ver_lt(v, "27.0.1"),
        },
    ],
    "gitlab": [
        {
            "cve_id": "CVE-2024-45409",
            "severity": "critical",
            "description": "SAML auth bypass via crafted SAML response (ruby-saml)",
            "cvss": 10.0,
            "affected": lambda v: _ver_lt(v, "17.3.3"),
        },
        {
            "cve_id": "CVE-2023-7028",
            "severity": "critical",
            "description": "Account takeover via password reset with two email addresses",
            "cvss": 10.0,
            "affected": lambda v: _ver_in(v, "16.1.0", "16.1.5") or _ver_in(v, "16.2.0", "16.2.8")
            or _ver_in(v, "16.3.0", "16.3.6") or _ver_in(v, "16.4.0", "16.4.4")
            or _ver_in(v, "16.5.0", "16.5.5") or _ver_in(v, "16.6.0", "16.6.3")
            or _ver_in(v, "16.7.0", "16.7.1"),
        },
        {
            "cve_id": "CVE-2023-2825",
            "severity": "critical",
            "description": "Path traversal to read arbitrary files on server",
            "cvss": 10.0,
            "affected": lambda v: v.startswith("16.0."),
        },
    ],
    "grafana": [
        {
            "cve_id": "CVE-2024-1313",
            "severity": "medium",
            "description": "IDOR allows deleting dashboard snapshots of other orgs",
            "cvss": 6.5,
            "affected": lambda v: _ver_in(v, "9.5.0", "9.5.18") or _ver_in(v, "10.0.0", "10.3.5"),
        },
        {
            "cve_id": "CVE-2023-6152",
            "severity": "medium",
            "description": "Email change without verification allows account takeover",
            "cvss": 5.4,
            "affected": lambda v: _ver_in(v, "2.5.0", "9.5.16") or _ver_in(v, "10.0.0", "10.3.1"),
        },
        {
            "cve_id": "CVE-2023-3128",
            "severity": "critical",
            "description": "Azure AD OAuth bypass via email claim allows admin access",
            "cvss": 9.8,
            "affected": lambda v: _ver_in(v, "6.7.0", "9.5.5") or _ver_in(v, "10.0.0", "10.0.0"),
        },
    ],
    "sonarqube": [
        {
            "cve_id": "CVE-2023-47159",
            "severity": "medium",
            "description": "SSRF via GitHub integration project import",
            "cvss": 6.5,
            "affected": lambda v: _ver_lt(v, "10.3"),
        },
        {
            "cve_id": "CVE-2024-47910",
            "severity": "high",
            "description": "Pre-auth GitHub integration webhook secret bypass",
            "cvss": 8.1,
            "affected": lambda v: _ver_in(v, "10.0", "10.6"),
        },
    ],
    "confluence": [
        {
            "cve_id": "CVE-2023-22515",
            "severity": "critical",
            "description": "Pre-auth privilege escalation to create admin accounts",
            "cvss": 10.0,
            "affected": lambda v: _ver_in(v, "8.0.0", "8.5.1"),
        },
        {
            "cve_id": "CVE-2023-22527",
            "severity": "critical",
            "description": "Pre-auth template injection RCE via OGNL",
            "cvss": 10.0,
            "affected": lambda v: _ver_in(v, "8.0.0", "8.5.3"),
        },
        {
            "cve_id": "CVE-2024-21683",
            "severity": "high",
            "description": "Post-auth RCE via code macro",
            "cvss": 8.8,
            "affected": lambda v: _ver_in(v, "5.2", "8.9.0"),
        },
    ],
    "jira": [
        {
            "cve_id": "CVE-2023-22507",
            "severity": "critical",
            "description": "Pre-auth RCE via template injection in Jira Server/DC",
            "cvss": 9.8,
            "affected": lambda v: _ver_in(v, "9.4.0", "9.4.7") or _ver_in(v, "9.5.0", "9.5.0"),
        },
        {
            "cve_id": "CVE-2024-21678",
            "severity": "high",
            "description": "Stored XSS leading to session hijacking",
            "cvss": 8.5,
            "affected": lambda v: _ver_in(v, "8.0.0", "9.4.14") or _ver_in(v, "9.5.0", "9.12.0"),
        },
    ],
    "tomcat": [
        {
            "cve_id": "CVE-2024-50379",
            "severity": "critical",
            "description": "TOCTOU race RCE via JSP on case-insensitive file system",
            "cvss": 9.8,
            "affected": lambda v: _ver_in(v, "9.0.0", "9.0.97") or _ver_in(v, "10.1.0", "10.1.33")
            or _ver_in(v, "11.0.0", "11.0.1"),
        },
        {
            "cve_id": "CVE-2024-52317",
            "severity": "critical",
            "description": "HTTP/2 request/response mix-up leaking data between sessions",
            "cvss": 9.1,
            "affected": lambda v: _ver_in(v, "9.0.0", "9.0.95") or _ver_in(v, "10.1.0", "10.1.31")
            or _ver_in(v, "11.0.0", "11.0.1"),
        },
        {
            "cve_id": "CVE-2024-23672",
            "severity": "high",
            "description": "WebSocket DoS via unclosed streams exhausting server resources",
            "cvss": 7.5,
            "affected": lambda v: _ver_in(v, "9.0.0", "9.0.85") or _ver_in(v, "10.1.0", "10.1.18")
            or _ver_in(v, "11.0.0", "11.0.0"),
        },
    ],
    "iis": [
        {
            "cve_id": "CVE-2023-36899",
            "severity": "high",
            "description": "ASP.NET elevation of privilege on IIS",
            "cvss": 8.1,
            "affected": None,
        },
    ],
    "exchange": [
        {
            "cve_id": "CVE-2024-21410",
            "severity": "critical",
            "description": "NTLM credential relay privilege escalation",
            "cvss": 9.8,
            "affected": lambda v: _ver_in(v, "15.1.0", "15.1.2507.35")
            or _ver_in(v, "15.2.0", "15.2.1544.11"),
        },
        {
            "cve_id": "CVE-2024-26198",
            "severity": "critical",
            "description": "RCE via crafted file placed on a network share",
            "cvss": 8.8,
            "affected": None,
        },
        {
            "cve_id": "CVE-2023-36439",
            "severity": "critical",
            "description": "Post-auth RCE via crafted PowerShell remoting",
            "cvss": 8.0,
            "affected": None,
        },
    ],
    "redis": [
        {
            "cve_id": "CVE-2024-31449",
            "severity": "critical",
            "description": "RCE via heap buffer overflow in Lua scripting engine",
            "cvss": 8.8,
            "affected": lambda v: _ver_lt(v, "7.2.6"),
        },
        {
            "cve_id": "CVE-2023-41056",
            "severity": "critical",
            "description": "Heap buffer overflow RCE in networking code",
            "cvss": 8.1,
            "affected": lambda v: _ver_in(v, "7.0.0", "7.0.15") or _ver_in(v, "7.2.0", "7.2.3"),
        },
    ],
    "mongodb": [
        {
            "cve_id": "CVE-2024-1351",
            "severity": "critical",
            "description": "Query privilege escalation via $convert/$natural operators",
            "cvss": 9.1,
            "affected": lambda v: _ver_in(v, "5.0.0", "5.0.24") or _ver_in(v, "6.0.0", "6.0.13")
            or _ver_in(v, "7.0.0", "7.0.5"),
        },
        {
            "cve_id": "CVE-2023-1409",
            "severity": "medium",
            "description": "TLS peer cert validation bypass on mongos",
            "cvss": 5.3,
            "affected": lambda v: _ver_in(v, "5.1.0", "5.3.2") or _ver_in(v, "6.0.0", "6.0.6"),
        },
    ],
    "mysql": [
        {
            "cve_id": "CVE-2024-20985",
            "severity": "medium",
            "description": "Server optimizer DoS via crafted queries",
            "cvss": 6.5,
            "affected": lambda v: _ver_le(v, "8.0.35") or _ver_in(v, "8.2.0", "8.2.0"),
        },
        {
            "cve_id": "CVE-2024-21047",
            "severity": "medium",
            "description": "Server InnoDB DoS via crafted queries by privileged user",
            "cvss": 4.9,
            "affected": lambda v: _ver_le(v, "8.0.36") or _ver_in(v, "8.3.0", "8.3.0"),
        },
    ],
    "postgresql": [
        {
            "cve_id": "CVE-2024-10979",
            "severity": "critical",
            "description": "PL/Perl environment variable manipulation code execution",
            "cvss": 8.8,
            "affected": lambda v: _ver_in(v, "12.0", "12.21") or _ver_in(v, "13.0", "13.17")
            or _ver_in(v, "14.0", "14.14") or _ver_in(v, "15.0", "15.9")
            or _ver_in(v, "16.0", "16.5") or _ver_in(v, "17.0", "17.1"),
        },
        {
            "cve_id": "CVE-2024-7348",
            "severity": "high",
            "description": "TOCTOU arbitrary SQL execution during pg_dump",
            "cvss": 7.5,
            "affected": lambda v: _ver_lt(v, "16.4"),
        },
    ],
    "kubernetes": [
        {
            "cve_id": "CVE-2024-3177",
            "severity": "high",
            "description": "Secret access bypass via service account token with dropped claims",
            "cvss": 8.1,
            "affected": lambda v: _ver_in(v, "1.26.0", "1.26.14") or _ver_in(v, "1.27.0", "1.27.12")
            or _ver_in(v, "1.28.0", "1.28.8") or _ver_in(v, "1.29.0", "1.29.3"),
        },
        {
            "cve_id": "CVE-2024-21626",
            "severity": "critical",
            "description": "runc container breakout via leaked fd to host filesystem",
            "cvss": 8.6,
            "affected": None,
        },
    ],
    "wordpress": [
        {
            "cve_id": "CVE-2024-6307",
            "severity": "medium",
            "description": "Contributor-level stored XSS via HTML API (< 6.5.5)",
            "cvss": 6.4,
            "affected": lambda v: _ver_lt(v, "6.5.5"),
        },
        {
            "cve_id": "CVE-2023-2745",
            "severity": "medium",
            "description": "Directory traversal via wp_lang parameter",
            "cvss": 5.4,
            "affected": lambda v: _ver_lt(v, "6.2.1"),
        },
    ],
    "rdp": [
        {
            "cve_id": "CVE-2019-0708",
            "severity": "critical",
            "description": "BlueKeep: Pre-auth RCE in RDP (wormable, Windows 7/2008R2)",
            "cvss": 9.8,
            "affected": None,
        },
        {
            "cve_id": "CVE-2024-38077",
            "severity": "critical",
            "description": "Windows RD Licensing heap buffer overflow RCE",
            "cvss": 9.8,
            "affected": None,
        },
    ],
}

_PRODUCT_ALIASES: dict[str, str] = {
    "apache httpd": "apache",
    "apache2": "apache",
    "httpd": "apache",
    "openssh": "openssh",
    "ssh": "openssh",
    "goanywhere mft": "goanywhere",
    "goanywhere": "goanywhere",
    "hashicorp vault": "vault",
    "microsoft exchange": "exchange",
    "microsoft-iis": "iis",
    "microsoft iis": "iis",
    "kubernetes api": "kubernetes",
    "k8s": "kubernetes",
    "apache tomcat": "tomcat",
    "wp": "wordpress",
}


_CDN_PRODUCTS = {"cloudfront httpd", "cloudfront", "akamighost", "akamai",
                  "fastly", "varnish", "cloudflare"}

def _normalize_product(product: str) -> str | None:
    p = product.lower().strip()
    if p in _CDN_PRODUCTS:
        return None
    if p in CVE_DATABASE:
        return p
    if p in _PRODUCT_ALIASES:
        return _PRODUCT_ALIASES[p]
    for key in CVE_DATABASE:
        if key in p or p in key:
            return key
    for alias, canonical in _PRODUCT_ALIASES.items():
        if alias in p:
            return canonical
    return None


def lookup_cves(product: str, version: str | None) -> list[dict]:
    key = _normalize_product(product)
    if not key:
        return []

    results = []
    for entry in CVE_DATABASE[key]:
        match_type = "possible"
        checker = entry["affected"]
        if version and _ver_valid(version) and checker is not None:
            try:
                if checker(version):
                    match_type = "confirmed"
                else:
                    continue
            except (ValueError, TypeError):
                match_type = "possible"
        results.append({
            "cve_id": entry["cve_id"],
            "severity": entry["severity"],
            "description": entry["description"],
            "cvss": entry["cvss"],
            "version_match": match_type,
        })
    return results
