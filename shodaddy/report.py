from __future__ import annotations

import dataclasses
import html
import json
import re
import sys

from shodaddy import __version__, color as C
from shodaddy.models import ScanResult, HostInfo, PortInfo, Finding


def _split_cve_findings(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    cves, regular = [], []
    for f in findings:
        if f.title.startswith("CVE-"):
            cves.append(f)
        else:
            regular.append(f)
    return cves, regular


def _parse_cve_id(title: str) -> str:
    m = re.match(r"(CVE-\d{4}-\d+)", title)
    return m.group(1) if m else title


def _parse_cvss(desc: str) -> str | None:
    m = re.search(r"CVSS[:\s]*(\d+\.?\d*)", desc)
    return m.group(1) if m else None


def _port_service_str(p: PortInfo) -> str:
    parts = []
    if p.product:
        parts.append(p.product)
    if p.version:
        parts.append(p.version)
    if not parts and p.service:
        parts.append(p.service)
    return " ".join(parts) or "unknown"


def _port_detail_str(p: PortInfo) -> str:
    svc = _port_service_str(p)
    extras = []
    if p.http_title:
        extras.append(f"title: {p.http_title}")
    if p.http_status:
        extras.append(f"{p.http_status}")
    if p.ssl and p.ssl.subject_cn:
        extras.append(f"CN: {p.ssl.subject_cn}")
    if extras:
        svc += f" [{', '.join(extras)}]"
    return svc


# ---------------------------------------------------------------------------
# TXT output (nmap-style)
# ---------------------------------------------------------------------------

def generate_txt(result: ScanResult, color: bool = False) -> str:
    out = sys.stdout if color else None
    W = 50

    def _c(fn, s):
        return fn(s, stream=out) if color else s

    def _section(title: str) -> list[str]:
        pad = W - len(title) - 5
        return [
            _c(C.cyan, "┌" + "─" * (W - 2) + "┐"),
            _c(C.cyan, "│") + f"  {_c(C.bcyan, title)}" + " " * max(pad, 1) + _c(C.cyan, "│"),
            _c(C.cyan, "└" + "─" * (W - 2) + "┘"),
        ]

    lines = []
    lines.append(_c(C.bcyan, f"Shodaddy {__version__}") + " — " + _c(C.dim, "Passive Recon via Shodan"))
    lines.append(f"{_c(C.dim, 'Scan date:')}  {result.scan_date}")
    if result.domain:
        lines.append(f"{_c(C.dim, 'Domain:')}     {_c(C.cyan, result.domain)}")
    if result.targets:
        lines.append(f"{_c(C.dim, 'Targets:')}    {len(result.targets)}")
    rem = str(result.credits_remaining) if result.credits_remaining is not None else "?"
    lines.append(f"{_c(C.dim, 'Credits:')}    {_c(C.yellow, str(result.credits_used))} used {_c(C.dim, '/')} {_c(C.yellow, rem)} remaining")
    lines.append("")

    # --- PORTS SEEN ---
    if result.port_map:
        lines += _section("PORTS SEEN")
        lines.append(f"  {_c(C.dim, 'PORT'):11s}  {_c(C.dim, 'HOSTS'):6s} {_c(C.dim, 'SERVICES')}")
        lines.append(f"  {_c(C.dim, '───────────  ───── ─────────────────────────')}")
        for port in sorted(result.port_map.keys()):
            entries = result.port_map[port]
            svcs = []
            seen_svc: set[str] = set()
            for e in entries:
                label = e.product or e.service or "unknown"
                if label not in seen_svc:
                    svcs.append(label)
                    seen_svc.add(label)
            proto = entries[0].protocol if entries else "tcp"
            port_str = f"{port}/{proto}"
            lines.append(f"  {_c(C.bgreen, f'{port_str:11s}')}  {str(len(entries)):5s} {', '.join(svcs)}")
        lines.append("")

    # --- HOST DETAILS ---
    if result.hosts:
        lines += _section("HOST DETAILS")
        for ip in sorted(result.hosts):
            h = result.hosts[ip]
            hostnames = ", ".join(h.hostnames) if h.hostnames else "no hostname"
            header = f"{_c(C.green, ip)} {_c(C.dim, f'({hostnames})')}"
            lines.append(f"  {_c(C.cyan, '┌─')} {header}")
            meta = []
            if h.org:
                meta.append(h.org)
            loc_parts = [p for p in [h.city, h.country] if p]
            if loc_parts:
                meta.append(", ".join(loc_parts))
            if h.asn:
                meta.append(h.asn)
            if h.os:
                meta.append(f"OS: {h.os}")
            if meta:
                lines.append(f"  {_c(C.cyan, '│')}  {_c(C.dim, ' | '.join(meta))}")
            for p in sorted(h.ports, key=lambda x: x.port):
                svc_name = p.service or "unknown"
                detail = _port_detail_str(p)
                port_str = f"{p.port}/{p.protocol}"
                lines.append(f"  {_c(C.cyan, '│')}  {_c(C.bgreen, f'{port_str:10s}')} {_c(C.green, 'open')}  {svc_name:8s} {_c(C.dim, detail)}")
            lines.append(f"  {_c(C.cyan, '└' + '─' * 44)}")
            lines.append("")

    # --- DORK HITS ---
    hits_with_results = [d for d in result.dork_hits if d.count > 0]
    if hits_with_results:
        lines += _section("DORK HITS")
        for d in hits_with_results:
            lines.append(f"  {_c(C.magenta, f'[{d.category}]')} {_c(C.byellow, str(d.count))} result(s)")
            for r in d.results[:5]:
                r_ip = r.get("ip", "")
                r_port = r.get("port", "")
                r_host = ", ".join(r.get("hostnames", []))
                lines.append(f"    {_c(C.green, str(r_ip))}:{r_port} {_c(C.dim, f'({r_host})')}")
        lines.append("")

    # --- SUBDOMAINS ---
    if result.subdomains:
        lines += _section("SUBDOMAINS")
        lines.append(f"  {_c(C.dim, 'FQDN'):41s} {_c(C.dim, 'TYPE'):7s} {_c(C.dim, 'VALUE')}")
        lines.append(f"  {_c(C.dim, '─' * 40 + ' ────── ─────────────────────────')}")
        for s in result.subdomains:
            lines.append(f"  {s.fqdn:40s} {_c(C.magenta, f'{s.record_type:6s}')} {_c(C.dim, s.value)}")
        lines.append("")

    # --- CVE / VULNERABILITY MAPPING ---
    cve_findings, regular_findings = _split_cve_findings(result.findings)
    if cve_findings:
        lines += _section("CVE / VULNERABILITY MAPPING")
        for f in cve_findings:
            cve_id = _parse_cve_id(f.title)
            cvss = _parse_cvss(f.description)
            if f.severity == "high":
                marker = _c(C.bred, "▲")
                sev_str = _c(C.bred, "HIGH    ")
                id_str = _c(C.bred, cve_id)
            elif f.severity == "medium":
                marker = _c(C.byellow, "●")
                sev_str = _c(C.byellow, "MEDIUM  ")
                id_str = _c(C.byellow, cve_id)
            else:
                marker = _c(C.blue, "○")
                sev_str = _c(C.blue, "INFO    ")
                id_str = _c(C.bcyan, cve_id)
            cvss_str = f" {_c(C.dim, 'CVSS:')} {_c(C.byellow, cvss)}" if cvss else ""
            rest = f.title[len(cve_id):].lstrip(": –—- ")
            lines.append(f"  {marker} {sev_str}{id_str}{cvss_str}")
            if rest:
                lines.append(f"           {rest}")
            lines.append(f"           {f.description}")
            if f.affected:
                lines.append(f"           {_c(C.dim, '→')} {_c(C.dim, ', '.join(f.affected))}")
            lines.append("")

    # --- FINDINGS ---
    if regular_findings:
        lines += _section("FINDINGS")
        for f in regular_findings:
            tag = f.severity.upper()
            if f.severity == "high":
                marker = _c(C.bred, "▲")
                tag_str = _c(C.bred, f"{tag:8s}")
            elif f.severity == "medium":
                marker = _c(C.byellow, "●")
                tag_str = _c(C.byellow, f"{tag:8s}")
            else:
                marker = _c(C.blue, "○")
                tag_str = _c(C.blue, f"{tag:8s}")
            lines.append(f"  {marker} {tag_str}{f.title}")
            lines.append(f"           {f.description}")
            if f.affected:
                lines.append(f"           {_c(C.dim, '→')} {_c(C.dim, ', '.join(f.affected))}")
            lines.append("")

    # --- SUMMARY ---
    total_services = sum(len(h.ports) for h in result.hosts.values())
    h_str = f"{len(result.hosts)} Hosts"
    p_str = f"{len(result.port_map)} Ports"
    s_str = f"{total_services} Services"
    f_str = f"{len(result.findings)} Findings"
    lines.append(_c(C.cyan, "┌" + "─" * (W - 2) + "┐"))
    lines.append(_c(C.cyan, "│") + f"  {_c(C.bgreen, h_str)}  {_c(C.dim, '│')}  {_c(C.byellow, p_str)}  {_c(C.dim, '│')}  {_c(C.bgreen, s_str)}  {_c(C.dim, '│')}  {_c(C.byellow, f_str)}  " + _c(C.cyan, "│"))
    lines.append(_c(C.cyan, "└" + "─" * (W - 2) + "┘"))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------

def generate_json(result: ScanResult) -> str:
    data = dataclasses.asdict(result)
    cve_findings, regular_findings = _split_cve_findings(result.findings)
    if cve_findings:
        data["vulnerabilities"] = []
        for f in cve_findings:
            cve_id = _parse_cve_id(f.title)
            cvss = _parse_cvss(f.description)
            data["vulnerabilities"].append({
                "cve_id": cve_id,
                "severity": f.severity,
                "cvss": float(cvss) if cvss else None,
                "description": f.description,
                "affected_hosts": f.affected,
            })
        data["findings"] = [dataclasses.asdict(f) for f in regular_findings]
    return json.dumps(data, indent=2, default=str, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# HTML output
# ---------------------------------------------------------------------------

_E = html.escape


def _cvss_color_class(cvss_str: str | None) -> str:
    if not cvss_str:
        return "cvss-low"
    try:
        v = float(cvss_str)
    except ValueError:
        return "cvss-low"
    if v >= 9.0:
        return "cvss-crit"
    if v >= 7.0:
        return "cvss-high"
    if v >= 4.0:
        return "cvss-med"
    return "cvss-low"


_SEV_ORDER = {"high": 0, "medium": 1, "info": 2}


def generate_html(result: ScanResult) -> str:
    title = result.domain or "Passive Recon"
    total_services = sum(len(h.ports) for h in result.hosts.values())

    ports_rows = ""
    for port in sorted(result.port_map.keys()):
        entries = result.port_map[port]
        svcs: list[str] = []
        seen: set[str] = set()
        for e in entries:
            label = _E(e.product or e.service or "unknown")
            if label not in seen:
                svcs.append(label)
                seen.add(label)
        hosts_col = ", ".join(f"{_E(e.ip)}" for e in entries)
        proto = entries[0].protocol if entries else "tcp"
        ports_rows += (
            f'<tr><td class="port-n">{port}/{proto}</td>'
            f'<td>{len(entries)}</td>'
            f'<td>{", ".join(svcs)}</td>'
            f'<td class="hosts-col">{hosts_col}</td></tr>\n'
        )

    host_cards = ""
    for ip in sorted(result.hosts):
        h = result.hosts[ip]
        hostnames = _E(", ".join(h.hostnames)) if h.hostnames else "no hostname"
        meta_parts: list[str] = []
        if h.org:
            meta_parts.append(_E(h.org))
        loc = ", ".join(p for p in [h.city, h.country] if p)
        if loc:
            meta_parts.append(_E(loc))
        if h.asn:
            meta_parts.append(_E(h.asn))
        if h.os:
            meta_parts.append(f"OS: {_E(h.os)}")
        meta_str = " &middot; ".join(meta_parts)

        port_rows = ""
        for p in sorted(h.ports, key=lambda x: x.port):
            svc = _E(p.service or "unknown")
            detail = _E(_port_detail_str(p))
            port_rows += (
                f'<div class="port-row">'
                f'<span class="pn">{p.port}/{p.protocol}</span>'
                f'<span class="ps">{svc}</span>'
                f'<span class="pd">{detail}</span>'
                f'</div>\n'
            )

        host_cards += f"""<div class="host-card">
<div class="host-ip">{_E(ip)} <span class="host-names">{hostnames}</span></div>
<div class="host-meta">{meta_str}</div>
{port_rows}
</div>
"""

    cve_findings, regular_findings = _split_cve_findings(result.findings)

    sorted_cves = sorted(cve_findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))
    sorted_regular = sorted(regular_findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))

    vuln_html = ""
    for f in sorted_cves:
        cve_id = _parse_cve_id(f.title)
        cvss = _parse_cvss(f.description)
        cls = {"high": "f-high", "medium": "f-med"}.get(f.severity, "f-info")
        cvss_cls = _cvss_color_class(cvss)
        cvss_badge = f'<span class="cvss-badge {cvss_cls}">{cvss}</span>' if cvss else ""
        rest = f.title[len(cve_id):].lstrip(": \u2013\u2014- ")
        nvd_link = f"https://nvd.nist.gov/vuln/detail/{_E(cve_id)}"
        vuln_html += f"""<div class="finding {cls}">
<div class="f-label"><a href="{nvd_link}" target="_blank" class="cve-link">{_E(cve_id)}</a> {cvss_badge}</div>
{('<div class="cve-title">' + _E(rest) + '</div>') if rest else ''}
<div class="f-desc">{_E(f.description)}</div>
{('<div class="f-affected">' + _E(", ".join(f.affected)) + '</div>') if f.affected else ''}
</div>
"""

    dev_staging: list[Finding] = []
    other_findings: list[Finding] = []
    for f in sorted_regular:
        if "dev/staging" in f.title.lower() or "dev/staging" in f.description.lower():
            dev_staging.append(f)
        else:
            other_findings.append(f)

    findings_html = ""
    for f in other_findings:
        cls = {"high": "f-high", "medium": "f-med"}.get(f.severity, "f-info")
        findings_html += f"""<div class="finding {cls}">
<div class="f-label">{_E(f.severity.upper())} &mdash; {_E(f.title)}</div>
<div class="f-desc">{_E(f.description)}</div>
{('<div class="f-affected">' + _E(", ".join(f.affected)) + '</div>') if f.affected else ''}
</div>
"""

    dev_html = ""
    for f in dev_staging:
        dev_html += f"""<div class="finding f-med">
<div class="f-label">{_E(f.title)}</div>
<div class="f-desc">{_E(f.description)}</div>
{('<div class="f-affected">' + _E(", ".join(f.affected)) + '</div>') if f.affected else ''}
</div>
"""

    dork_html = ""
    hits = [d for d in result.dork_hits if d.count > 0]
    if hits:
        for d in hits:
            dork_html += f'<div class="dork-hit"><span class="dork-cat">{_E(d.category)}</span> <span class="dork-count">{d.count} hit(s)</span></div>\n'

    subs_html = ""
    if result.subdomains:
        for s in result.subdomains:
            subs_html += (
                f'<tr><td>{_E(s.fqdn)}</td>'
                f'<td class="rec-type">{_E(s.record_type)}</td>'
                f'<td>{_E(s.value)}</td></tr>\n'
            )

    n_high = sum(1 for f in result.findings if f.severity == "high")
    n_med = sum(1 for f in result.findings if f.severity == "medium")

    toc_items = []
    if vuln_html:
        toc_items.append('<a href="#sec-vulns" class="toc-link toc-red">Vulnerabilities</a>')
    if findings_html:
        toc_items.append('<a href="#sec-findings" class="toc-link toc-amber">Findings</a>')
    if dev_html:
        toc_items.append('<a href="#sec-devstaging" class="toc-link toc-amber">Dev/Staging</a>')
    toc_items.append('<a href="#sec-ports" class="toc-link toc-green">Ports</a>')
    toc_items.append('<a href="#sec-hosts" class="toc-link toc-accent">Hosts</a>')
    if dork_html:
        toc_items.append('<a href="#sec-dorks" class="toc-link toc-purple">Dorks</a>')
    if subs_html:
        toc_items.append('<a href="#sec-subs" class="toc-link toc-cyan">Subdomains</a>')
    toc_bar = " ".join(toc_items)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_E(title)} &mdash; Shodaddy Report</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg:#0d1117;--surface:#161b22;--raised:#1c2333;--border:#30363d;
  --text:#e6edf3;--muted:#8b949e;--dim:#484f58;
  --accent:#58a6ff;--green:#3fb950;--amber:#d29922;--red:#f85149;--purple:#bc8cff;--cyan:#39d2c0;
  --green-bg:#0d2818;--amber-bg:#2d1f04;--red-bg:#3d1418;--accent-bg:#0d1f3c;--purple-bg:#1f0d3a;
  --mono:'JetBrains Mono',monospace;--sans:'Inter',system-ui,sans-serif;
  color-scheme:dark;
}}
*{{margin:0;padding:0;box-sizing:border-box}}
body{{background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;line-height:1.55}}

header{{background:var(--surface);padding:24px 28px 18px;border-bottom:1px solid var(--border);display:flex;align-items:baseline;gap:16px;flex-wrap:wrap}}
header h1{{font-family:var(--mono);font-size:22px;font-weight:700;color:var(--accent);letter-spacing:-.02em}}
.meta{{font-family:var(--mono);font-size:12px;color:var(--muted)}}
.badge{{display:inline-block;padding:3px 8px;border-radius:12px;font-family:var(--mono);font-size:10px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;background:var(--green-bg);color:var(--green);border:1px solid color-mix(in srgb,var(--green) 30%,transparent)}}

.stats{{display:flex;flex-wrap:wrap;gap:1px;background:var(--border);border-bottom:1px solid var(--border)}}
.stat{{background:var(--surface);flex:1 1 130px;padding:16px 20px;min-width:0}}
.stat-num{{font-family:var(--mono);font-size:28px;font-weight:700}}
.stat-label{{font-family:var(--mono);font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-top:2px}}
.stat-warn{{color:var(--red)}}

.toc{{background:var(--surface);padding:10px 28px;border-bottom:1px solid var(--border);display:flex;flex-wrap:wrap;gap:6px;align-items:center}}
.toc-label{{font-family:var(--mono);font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-right:6px}}
.toc-link{{font-family:var(--mono);font-size:11px;text-decoration:none;padding:3px 10px;border-radius:12px;border:1px solid var(--border);color:var(--muted);transition:all .15s}}
.toc-link:hover{{background:var(--raised);color:var(--text)}}
.toc-red{{border-color:color-mix(in srgb,var(--red) 40%,transparent)}}
.toc-red:hover{{color:var(--red)}}
.toc-amber{{border-color:color-mix(in srgb,var(--amber) 40%,transparent)}}
.toc-amber:hover{{color:var(--amber)}}
.toc-green{{border-color:color-mix(in srgb,var(--green) 40%,transparent)}}
.toc-green:hover{{color:var(--green)}}
.toc-accent{{border-color:color-mix(in srgb,var(--accent) 40%,transparent)}}
.toc-accent:hover{{color:var(--accent)}}
.toc-purple{{border-color:color-mix(in srgb,var(--purple) 40%,transparent)}}
.toc-purple:hover{{color:var(--purple)}}
.toc-cyan{{border-color:color-mix(in srgb,var(--cyan) 40%,transparent)}}
.toc-cyan:hover{{color:var(--cyan)}}

main{{max-width:1400px;margin:0 auto;padding:24px 20px}}
.section{{margin-bottom:28px}}
.sec-head{{font-family:var(--mono);font-size:13px;font-weight:600;color:var(--muted);letter-spacing:.06em;text-transform:uppercase;margin-bottom:12px;padding-bottom:8px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}}
.sec-head .dot{{width:8px;height:8px;border-radius:50%;flex-shrink:0}}
.sec-count{{font-weight:400;color:var(--dim);font-size:11px;margin-left:auto}}

table{{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:12px}}
th{{text-align:left;color:var(--dim);font-weight:500;padding:6px 12px 6px 0;border-bottom:1px solid var(--border);font-size:11px;letter-spacing:.04em;text-transform:uppercase}}
td{{padding:5px 12px 5px 0;border-bottom:1px solid var(--border)}}
.port-n{{color:var(--green);font-weight:600;min-width:70px}}
.rec-type{{color:var(--purple);min-width:50px}}
.hosts-col{{color:var(--muted);font-size:11px;max-width:300px;word-break:break-all}}

.host-card{{background:var(--raised);border:1px solid var(--border);border-radius:6px;padding:14px 16px;margin-bottom:8px}}
.host-ip{{font-family:var(--mono);font-size:14px;font-weight:700}}
.host-names{{font-weight:400;color:var(--muted);font-size:12px}}
.host-meta{{font-family:var(--mono);font-size:11px;color:var(--muted);margin-bottom:10px}}
.port-row{{display:flex;gap:8px;padding:3px 0;font-family:var(--mono);font-size:12px}}
.pn{{min-width:56px;font-weight:600;color:var(--green)}}
.ps{{min-width:60px;color:var(--dim)}}
.pd{{color:var(--muted)}}

details.host-details>summary{{cursor:pointer;font-family:var(--mono);font-size:13px;color:var(--accent);padding:10px 14px;background:var(--raised);border:1px solid var(--border);border-radius:6px;list-style:none;user-select:none}}
details.host-details>summary::-webkit-details-marker{{display:none}}
details.host-details>summary::before{{content:"\\25B6";display:inline-block;margin-right:8px;font-size:10px;transition:transform .15s}}
details.host-details[open]>summary::before{{transform:rotate(90deg)}}
details.host-details>summary:hover{{background:var(--surface)}}

.finding{{background:var(--raised);border-radius:0 6px 6px 0;padding:12px 14px;margin-bottom:8px;font-size:13px;line-height:1.6}}
.f-high{{border-left:3px solid var(--red)}}.f-high .f-label{{color:var(--red)}}
.f-med{{border-left:3px solid var(--amber)}}.f-med .f-label{{color:var(--amber)}}
.f-info{{border-left:3px solid var(--accent)}}.f-info .f-label{{color:var(--accent)}}
.f-label{{font-family:var(--mono);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px}}
.f-desc{{color:var(--muted);font-size:12px}}
.f-affected{{font-family:var(--mono);font-size:11px;color:var(--dim);margin-top:4px}}

.dork-hit{{background:var(--raised);border:1px solid var(--border);border-radius:5px;padding:8px 10px;margin-bottom:4px;font-family:var(--mono);font-size:12px;display:flex;gap:12px}}
.dork-cat{{color:var(--purple);font-weight:600}}.dork-count{{color:var(--muted)}}

.cve-link{{color:inherit;text-decoration:none;font-size:13px;font-weight:700}}
.cve-link:hover{{text-decoration:underline}}
.cvss-badge{{display:inline-block;padding:2px 7px;border-radius:3px;font-size:10px;font-weight:700;margin-left:6px}}
.cvss-crit{{background:var(--red);color:#fff}}
.cvss-high{{background:var(--red-bg);color:var(--red)}}
.cvss-med{{background:var(--amber-bg);color:var(--amber)}}
.cvss-low{{background:var(--accent-bg);color:var(--accent)}}
.cve-title{{color:var(--text);font-size:13px;margin-bottom:2px}}

@media(max-width:900px){{
  .stats{{flex-direction:column}}
  .stat{{flex:none}}
  header{{flex-direction:column;gap:8px}}
}}
@media print{{
  :root{{--bg:#fff;--surface:#fff;--raised:#f6f6f6;--border:#ddd;--text:#111;--muted:#555;--dim:#888;color-scheme:light}}
  body{{background:#fff;color:#111}}
  .toc,.badge{{display:none}}
  .finding{{border-left-width:4px}}
  details.host-details{{open:true}}
  details.host-details>summary{{display:none}}
}}
</style>
</head>
<body>
<header>
  <h1>SHODADDY &mdash; {_E(title)}</h1>
  <span class="meta">Passive Recon &mdash; {_E(result.scan_date)}</span>
  <span class="badge">100% Passive</span>
  <span class="meta" style="margin-left:auto">Mode: {_E(result.mode)} &middot; Credits: {result.credits_used} used / {result.credits_remaining if result.credits_remaining is not None else '?'} remaining</span>
</header>

<div class="stats">
  <div class="stat"><div class="stat-num">{len(result.hosts)}</div><div class="stat-label">Hosts</div></div>
  <div class="stat"><div class="stat-num">{len(result.port_map)}</div><div class="stat-label">Unique Ports</div></div>
  <div class="stat"><div class="stat-num">{total_services}</div><div class="stat-label">Services</div></div>
  <div class="stat"><div class="stat-num{' stat-warn' if n_high else ''}">{n_high}</div><div class="stat-label">High</div></div>
  <div class="stat"><div class="stat-num" style="{'color:var(--amber)' if n_med else ''}">{n_med}</div><div class="stat-label">Medium</div></div>
  <div class="stat"><div class="stat-num{' stat-warn' if sorted_cves else ''}">{len(sorted_cves)}</div><div class="stat-label">CVEs</div></div>
  <div class="stat"><div class="stat-num">{len(result.subdomains)}</div><div class="stat-label">Subdomains</div></div>
</div>

<nav class="toc"><span class="toc-label">Jump to</span>{toc_bar}</nav>

<main>

{'<div class="section" id="sec-vulns"><div class="sec-head"><span class="dot" style="background:var(--red)"></span>Vulnerabilities (CVE)<span class="sec-count">' + str(len(sorted_cves)) + '</span></div>' + vuln_html + '</div>' if vuln_html else ''}

{'<div class="section" id="sec-findings"><div class="sec-head"><span class="dot" style="background:var(--amber)"></span>Findings<span class="sec-count">' + str(len(other_findings)) + '</span></div>' + findings_html + '</div>' if findings_html else ''}

{'<div class="section" id="sec-devstaging"><div class="sec-head"><span class="dot" style="background:var(--amber)"></span>Dev / Staging / Test<span class="sec-count">' + str(len(dev_staging)) + '</span></div>' + dev_html + '</div>' if dev_html else ''}

<div class="section" id="sec-ports">
<div class="sec-head"><span class="dot" style="background:var(--green)"></span>Ports Seen<span class="sec-count">{len(result.port_map)}</span></div>
<table>
<tr><th>Port</th><th>Hosts</th><th>Services</th><th>IPs</th></tr>
{ports_rows}
</table>
</div>

<div class="section" id="sec-hosts">
<div class="sec-head"><span class="dot" style="background:var(--accent)"></span>Host Details<span class="sec-count">{len(result.hosts)}</span></div>
<details class="host-details">
<summary>{len(result.hosts)} hosts &mdash; click to expand</summary>
{host_cards}
</details>
</div>

{'<div class="section" id="sec-dorks"><div class="sec-head"><span class="dot" style="background:var(--purple)"></span>Dork Hits</div>' + dork_html + '</div>' if dork_html else ''}

{'<div class="section" id="sec-subs"><div class="sec-head"><span class="dot" style="background:var(--cyan)"></span>Subdomains<span class="sec-count">' + str(len(result.subdomains)) + '</span></div><table><tr><th>FQDN</th><th>Type</th><th>Value</th></tr>' + subs_html + '</table></div>' if subs_html else ''}

</main>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# File writer
# ---------------------------------------------------------------------------

def write_outputs(
    result: ScanResult,
    txt_path: str | None = None,
    json_path: str | None = None,
    html_path: str | None = None,
) -> None:
    if txt_path is not None:
        use_color = txt_path == "-" and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
        content = generate_txt(result, color=use_color)
        if txt_path == "-":
            sys.stdout.write(content)
        else:
            with open(txt_path, "w") as f:
                f.write(content)

    if json_path is not None:
        content = generate_json(result)
        if json_path == "-":
            sys.stdout.write(content)
        else:
            with open(json_path, "w") as f:
                f.write(content)

    if html_path is not None:
        content = generate_html(result)
        if html_path == "-":
            sys.stdout.write(content)
        else:
            with open(html_path, "w") as f:
                f.write(content)
