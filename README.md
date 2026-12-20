# SHODADDY

Passive reconnaissance via Shodan -- zero packets to target.

Shodaddy queries the Shodan API to enumerate subdomains, gather host intelligence,
pivot on SSL certificates, run targeted dork searches, and map known CVEs against
discovered services. It never sends a single packet to the target. All data comes
from Shodan's existing scan database.

## What It Does

1. **Subdomain enumeration** -- discovers subdomains via Shodan's DNS API.
2. **Host intelligence** -- queries each resolved IP for open ports, banners, products, versions, SSL certs, and ASN info.
3. **SSL certificate pivoting** -- searches for other hosts sharing the target's SSL certificates to find infrastructure not in DNS.
4. **Shodan dork searches** -- runs 14 (default) or 29 (deep) targeted queries for exposed services: Jenkins, Kubernetes, Elasticsearch, Swagger UI, directory listings, and more.
5. **CVE mapping** -- cross-references discovered products and versions against a local database of 61 high-impact CVEs across 23 products.
6. **Automated analysis** -- flags risky ports, known products, default pages, expired certs, shared hosting, dev/staging subdomains, and infrastructure grouping. CDN noise from Akamai, Cloudflare, Fastly, and CloudFront is automatically suppressed.

## Installation

Requires Python 3.10+ and a [Shodan API key](https://account.shodan.io/) (membership plan recommended for SSL pivots and dork searches).

```bash
# Recommended: install as a global tool
uv tool install .

# Or: standard pip install
pip install .

# Or: editable install for development
pip install -e .
```

Single dependency: `shodan>=1.31.0`.

## API Key Setup

Shodaddy accepts a Shodan API key two ways:

1. `-k KEY` / `--api-key KEY` command-line flag
2. `SHODAN_API_KEY` environment variable

```bash
# Environment variable (recommended — add to your shell profile)
export SHODAN_API_KEY=your_key_here

# Or pass directly
shodaddy -k your_key_here -d example.com
```

No API key files are read from disk — keys stay out of the repo.

## Usage

```
shodaddy [targets...] [options]
```

### Examples

```bash
# Single IP lookup (free, 0 credits)
shodaddy 1.2.3.4

# Domain enumeration (subdomains + host lookup + SSL pivots + dorks)
shodaddy -d example.com

# Input from file (one target per line, # comments skipped)
shodaddy -iL targets.txt

# CIDR range (expands to individual IPs, capped at 1024)
shodaddy 10.0.0.0/24

# Mix targets and domain enum
shodaddy 1.2.3.4 internal.example.com -d example.com

# Quick mode: host lookups only, 0 credits
shodaddy -d example.com --quick

# Deep mode: runs all 29 dorks (TIER1 + TIER2)
shodaddy -d example.com --deep

# All output formats at once
shodaddy -d example.com -oA report

# Cap credit usage
shodaddy -d example.com --budget 10

# Skip dork searches
shodaddy -d example.com --no-dorks

# Quiet mode (no progress output, just results)
shodaddy -d example.com -oA report -q
```

### Options

| Flag | Description |
|------|-------------|
| `-d DOMAIN` | Enumerate subdomains via Shodan DNS |
| `-iL FILE` | Read targets from file (- for stdin) |
| `--quick` | Host lookups only, skip SSL pivots and dorks |
| `--deep` | Include TIER2 dorks (29 total queries) |
| `-oN FILE` | Text output (- for stdout) |
| `-oJ FILE` | JSON output (- for stdout) |
| `-oH FILE` | HTML report |
| `-oA BASE` | All formats: BASE.txt, BASE.json, BASE.html |
| `-k`, `--api-key KEY` | Shodan API key |
| `--concurrency N` | Worker threads for host lookups (default: 3) |
| `--budget N` | Maximum API credits to spend on dorks |
| `--no-dorks` | Skip dork searches entirely |
| `-q, --quiet` | Suppress progress output |
| `--version` | Show version |

## API Credit Usage

Understanding exactly what costs Shodan API credits and what doesn't.

### Free Operations (0 credits)

| Shodan API Call | Used By | Notes |
|-----------------|---------|-------|
| `api.host(ip)` | Host lookups | Returns ports, banners, certs, ASN for a single IP. Free on all plans |
| `socket.getaddrinfo()` | Hostname resolution | Resolves hostnames to IPs via system DNS. No Shodan API call |
| `api.count(query)` | Dork pre-check | Returns how many results a search would have, without returning them. Used to skip 0-hit dorks before spending a credit on `api.search()` |
| `api.info()` | Credit balance check | Returns account info and remaining query credits |

### Paid Operations (1 credit each)

| Shodan API Call | Used By | Notes |
|-----------------|---------|-------|
| `api.dns.domain_info()` | Subdomain enumeration | 1 credit per page of results. Most domains fit in 1 page; large domains may use more |
| `api.search(query)` | SSL pivots | 3 queries: `ssl:"domain"`, `ssl.cert.subject.cn:"domain"`, `ssl.cert.subject.cn:"*.domain"`. Each costs 1 credit |
| `api.search(query)` | Dork searches | Only called when `api.count()` returns >0 hits (skips dead dorks for free). 1 credit per dork category with results |

### Credit Cost by Mode

| Mode | Command | Max Credits | Typical Credits |
|------|---------|-------------|-----------------|
| **Quick** | `shodaddy -d example.com --quick` | ~1 | 1 (domain lookup only) |
| **Default** | `shodaddy -d example.com` | ~18 | 5-10 (most dorks return 0 and get skipped free) |
| **Deep** | `shodaddy -d example.com --deep` | ~33 | 8-15 |
| **IP only** | `shodaddy 1.2.3.4` | **0** | **0** |
| **No dorks** | `shodaddy -d example.com --no-dorks` | ~4 | 1-4 (domain lookup + SSL pivots) |

**How the count-then-search optimization works:** Before each dork, Shodaddy calls `api.count(query)` (free) to check if there are any results. If the count is 0, it skips `api.search()` entirely and saves a credit. This means you only pay for dorks that actually find something.

**Budget cap:** Use `--budget N` to set a hard limit on credits spent on dork searches. SSL pivot and domain enumeration credits are separate and not capped by `--budget`.

### Plan Requirements

| Feature | Free Plan | Membership Plan |
|---------|-----------|-----------------|
| Host lookups (`api.host`) | Yes | Yes |
| Subdomain enumeration (`-d`) | No (needs credits) | Yes |
| Hostname resolution | Yes (system DNS) | Yes (system DNS) |
| SSL pivots (`api.search`) | No (needs credits) | Yes |
| Dork searches (`api.search`) | No (needs credits) | Yes |

A free Shodan API key works for host lookups and hostname resolution. Subdomain enumeration (`-d`), SSL pivots, and dork searches require query credits, which come with a Shodan membership plan.

## Output Formats

**TXT** (`-oN`) -- Terminal-style report with box-drawing characters, severity icons, host cards, port tables, and a separated CVE section. Colors are auto-detected (on for TTY, off for files/pipes).

**JSON** (`-oJ`) -- Structured data with top-level keys: `hosts`, `port_map`, `findings`, `vulnerabilities`, `dork_hits`, `subdomains`. The `vulnerabilities` key separates CVE findings from general findings, each with `cve_id`, `severity`, `cvss`, and `affected_hosts`.

**HTML** (`-oH`) -- Self-contained dark-themed report with stat cards, host detail cards, CVE section with clickable NVD links and CVSS score badges, and a findings section with colored severity borders.

## Analysis Features

| Feature | Details |
|---------|---------|
| Risky ports | 15 ports flagged: RDP, VNC, SMB, Redis, MongoDB, Elasticsearch, PostgreSQL, MySQL, Memcached, etcd, Kubernetes API, Kubelet, Consul, ZooKeeper, rpcbind |
| Known products | 26 product signatures: Jenkins, GitLab, Grafana, Vault, Splunk, Kibana, Jira, Confluence, and more |
| CVE database | 23 products, 61 high-impact CVEs with version-aware matching |
| CDN filtering | Akamai, Cloudflare, Fastly, and CloudFront automatically detected and noise-suppressed |
| Dev/staging detection | Flags subdomains containing: dev, stage, staging, test, demo, uat, qa, sandbox, internal, preprod, canary, alpha, beta |
| Infrastructure grouping | Groups hosts by /24 subnet and organization |
| Default pages | Detects nginx, Apache, IIS, and OpenResty default/welcome pages |
| Expired SSL certs | Flags expired certificates (suppressed on CDN) |

### CVE Coverage

Products with version-aware CVE matching:

| Product | CVEs | Notable |
|---------|------|---------|
| OpenSSH | 4 | CVE-2024-6387 (regreSSHion) |
| nginx | 5 | CVE-2023-44487 (HTTP/2 Rapid Reset) |
| Apache httpd | 5 | CVE-2024-38476 (SSRF), CVE-2023-25690 (smuggling) |
| Jenkins | 3 | CVE-2024-23897 (pre-auth file read) |
| GoAnywhere MFT | 2 | CVE-2023-0669 (pre-auth RCE) |
| GitLab | 3 | CVE-2023-7028 (account takeover) |
| Confluence | 3 | CVE-2023-22515 (admin create) |
| Exchange | 3 | CVE-2024-21410 (NTLM relay) |
| RDP | 2 | CVE-2019-0708 (BlueKeep) |
| Elasticsearch | 3 | CVE-2023-46674 (SSRF) |
| Redis | 2 | CVE-2024-31449 (RCE) |
| Vault | 3 | CVE-2024-2048 (auth bypass) |
| Tomcat | 3 | CVE-2024-50379 (RCE) |
| Grafana, Jira, MongoDB, MySQL, PostgreSQL, Kubernetes, WordPress, SonarQube, Nextcloud, IIS | 2-3 each | |

When a version is detected, only CVEs affecting that version range are reported (marked "confirmed"). When no version is available, all CVEs for the product are listed (marked "possible").

## Limitations

- **100% passive** -- no active probing means no screenshots, no tech stack fingerprinting beyond Shodan banners, no HTTP probe to verify findings.
- **CDN-heavy targets** show limited actionable data. Most ports are CDN edge infrastructure, not the target's own servers.
- **Shodan data freshness** -- host data may be days or weeks old. Ports that were open during Shodan's last scan may since have been closed.
- **CVE database is static** -- the 61 CVEs are hardcoded and need manual updates. No live CVE feed.
- **Subdomain enumeration** depends on what Shodan's DNS database has seen. It will miss subdomains not in Shodan's records.
- **Free API plan** -- host lookups and DNS work, but SSL pivots and dork searches require credits (membership plan).

## Inspiration

Shodaddy was inspired by [smap](https://github.com/s0md3v/smap) and [Karma v2](https://github.com/Dheerajmadhukar/karma_v2), two excellent passive reconnaissance tools that showed what's possible with Shodan's API without touching the target.

## License

MIT
