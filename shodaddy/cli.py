from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone

import shodan

from shodaddy import __version__
from shodaddy.color import bcyan, bgreen, bred, byellow, cyan, dim, green, red, yellow
from shodaddy.models import ScanResult
from shodaddy.collector import (
    resolve_api_key,
    resolve_targets,
    collect_dns,
    collect_hosts,
    dedupe_ips,
    run_ssl_pivots,
    run_dorks,
)
from shodaddy.analysis import aggregate_ports, run_analysis
from shodaddy.report import write_outputs


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="shodaddy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Passive reconnaissance via Shodan — zero packets to target",
        epilog=(
            "examples:\n"
            "  shodaddy 1.2.3.4                        Single IP lookup (0 credits)\n"
            "  shodaddy -d example.com -oA report       Domain enum + all outputs\n"
            "  shodaddy -d example.com --quick           Subdomain + host lookup only (0 credits)\n"
            "  shodaddy -d example.com --deep            Full dork sweep (TIER1 + TIER2)\n"
            "  shodaddy -iL targets.txt -oH report.html  Targets from file, HTML report\n"
            "  shodaddy 10.0.0.0/24 -oJ results.json    CIDR range, JSON output\n"
        ),
    )

    target = p.add_argument_group("targets")
    target.add_argument("targets", nargs="*", help="IPs, hostnames, CIDRs, or domains")
    target.add_argument("-d", "--domain", help="enumerate subdomains via Shodan DNS")
    target.add_argument("-iL", "--input-list", help="read targets from file (- for stdin)")

    mode = p.add_argument_group("scan mode")
    mode_ex = mode.add_mutually_exclusive_group()
    mode_ex.add_argument("--quick", action="store_true", help="host lookups only, no SSL pivots or dorks (0 credits)")
    mode_ex.add_argument("--deep", action="store_true", help="include TIER2 dorks (29 total queries)")

    output = p.add_argument_group("output")
    output.add_argument("-oN", "--output-txt", metavar="FILE", help="text report (- for stdout)")
    output.add_argument("-oJ", "--output-json", metavar="FILE", help="JSON output (- for stdout)")
    output.add_argument("-oH", "--output-html", metavar="FILE", help="HTML report")
    output.add_argument("-oA", "--output-all", metavar="BASE", help="all formats: BASE.txt/.json/.html")

    tuning = p.add_argument_group("tuning")
    tuning.add_argument("-k", "--api-key", help="Shodan API key (or set SHODAN_API_KEY env)")
    tuning.add_argument("--concurrency", type=int, default=3, metavar="N", help="worker threads (default: 3)")
    tuning.add_argument("--budget", type=int, default=None, metavar="N", help="max credits to spend on dorks")
    tuning.add_argument("--no-dorks", action="store_true", help="skip dork searches entirely")
    tuning.add_argument("-q", "--quiet", action="store_true", help="suppress progress output")
    tuning.add_argument("--version", action="version", version=f"shodaddy {__version__}")

    return p.parse_args(argv)


def _banner() -> str:
    art = (
        "   ███████╗██╗  ██╗ ██████╗ ██████╗  █████╗ ██████╗ ██████╗ ██╗   ██╗\n"
        "   ██╔════╝██║  ██║██╔═══██╗██╔══██╗██╔══██╗██╔══██╗██╔══██╗╚██╗ ██╔╝\n"
        "   ███████╗███████║██║   ██║██║  ██║███████║██║  ██║██║  ██║ ╚████╔╝ \n"
        "   ╚════██║██╔══██║██║   ██║██║  ██║██╔══██║██║  ██║██║  ██║  ╚██╔╝  \n"
        "   ███████║██║  ██║╚██████╔╝██████╔╝██║  ██║██████╔╝██████╔╝   ██║   \n"
        "   ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═════╝ ╚═════╝    ╚═╝   "
    )
    colored_art = "\n".join(cyan(line) for line in art.split("\n"))
    sub = dim(f"             v{__version__} — Passive Recon via Shodan")
    tag = green("         Zero packets to target.") + " " + bgreen("100% passive.")
    sep = dim("    ─────────────────────────────────────────────────────")
    return f"{colored_art}\n{sub}\n{tag}\n{sep}"


def main(argv: list[str] | None = None) -> None:
    try:
        _main(argv)
    except KeyboardInterrupt:
        _err(f"\n{bred('[!]')} Interrupted")
        sys.exit(130)


def _main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    t0 = time.monotonic()

    if not args.quiet:
        _err(_banner())
        _err("")

    # Collect targets from all sources
    targets: list[str] = list(args.targets or [])

    if args.input_list:
        if args.input_list == "-":
            for line in sys.stdin:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
        else:
            with open(args.input_list) as src:
                for line in src:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)

    if not targets and not args.domain:
        _err(f"{bred('Error:')} provide targets as arguments, via -iL, or use -d for domain enumeration")
        sys.exit(1)

    # Resolve API key
    try:
        key = resolve_api_key(args.api_key)
    except FileNotFoundError as e:
        _err(f"{bred('Error:')} {e}")
        sys.exit(1)

    api = shodan.Shodan(key)

    # Resolve output paths
    txt_path = args.output_txt
    json_path = args.output_json
    html_path = args.output_html
    if args.output_all:
        txt_path = txt_path or f"{args.output_all}.txt"
        json_path = json_path or f"{args.output_all}.json"
        html_path = html_path or f"{args.output_all}.html"

    # Default to txt on stdout if no output specified
    if not any([txt_path, json_path, html_path]):
        txt_path = "-"

    # Init result
    result = ScanResult(
        scan_date=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        domain=args.domain,
        targets=targets,
        mode="quick" if args.quick else ("deep" if args.deep else "default"),
    )

    credits_used = 0

    # Stage 0: Domain enumeration (optional)
    if args.domain:
        if not args.quiet:
            _err(f"{bcyan('[*]')} Enumerating subdomains for {cyan(args.domain)}...")
        try:
            dns_info, subs = collect_dns(api, args.domain)
            result.dns = dns_info
            result.subdomains = subs
            sub_ips = dedupe_ips(subs)
            if not args.quiet:
                _err(f"    Found {byellow(str(len(subs)))} records, {byellow(str(len(sub_ips)))} unique IPs")
            existing = set(targets)
            for ip in sub_ips:
                if ip not in existing:
                    targets.append(ip)
                    existing.add(ip)
        except shodan.APIError as e:
            _err(f"    {red('DNS enumeration failed:')} {red(str(e))}")

    if not targets:
        _err(f"{bred('Error:')} no targets to scan")
        sys.exit(1)

    # Stage 1: Resolve hostnames to IPs
    if not args.quiet:
        _err(f"{bcyan('[*]')} Resolving {byellow(str(len(targets)))} targets...")
    try:
        ips = resolve_targets(api, targets)
    except shodan.APIError as e:
        _err(f"    {red('Resolution failed:')} {red(str(e))}")
        ips = [t for t in targets if _is_ip(t)]

    if not args.quiet:
        _err(f"    {byellow(str(len(ips)))} unique IPs to query")

    # Stage 2: Host lookups
    if not args.quiet:
        _err(f"{bcyan('[*]')} Querying Shodan for host details...")
    result.hosts = collect_hosts(api, ips, concurrency=args.concurrency)
    if not args.quiet:
        total_ports = sum(len(h.ports) for h in result.hosts.values())
        _err(f"    {byellow(str(len(result.hosts)))} hosts, {byellow(str(total_ports))} open ports")

    # Stage 3: SSL pivots (unless --quick or --no-dorks)
    if args.domain and not args.quick and not args.no_dorks:
        if not args.quiet:
            _err(f"{bcyan('[*]')} Running SSL certificate pivots...")
        try:
            new_ips, pivot_credits = run_ssl_pivots(api, args.domain, known_ips=set(result.hosts.keys()))
            credits_used += pivot_credits
            if new_ips:
                if not args.quiet:
                    _err(f"    Found {byellow(str(len(new_ips)))} new IPs via SSL pivoting")
                extra_hosts = collect_hosts(api, new_ips, concurrency=args.concurrency)
                result.hosts.update(extra_hosts)
        except shodan.APIError as e:
            _err(f"    {red('SSL pivot failed:')} {red(str(e))}")

    # Stage 4: Dork searches (unless --quick or --no-dorks)
    if args.domain and not args.quick and not args.no_dorks:
        if not args.quiet:
            _err(f"{bcyan('[*]')} Running dork searches...")
        try:
            hits, dork_credits = run_dorks(
                api, args.domain, deep=args.deep, budget=args.budget
            )
            result.dork_hits = hits
            credits_used += dork_credits
            hit_count = sum(h.count for h in hits)
            if not args.quiet:
                _err(f"    {byellow(str(len(hits)))} dork categories, {byellow(str(hit_count))} total hits, {yellow(str(dork_credits))} credits used")
        except shodan.APIError as e:
            _err(f"    {red('Dork search failed:')} {red(str(e))}")

    # Analysis
    if not args.quiet:
        _err(f"{bcyan('[*]')} Analyzing...")
    result.port_map = aggregate_ports(result.hosts)
    result.findings = run_analysis(result)
    result.credits_used = credits_used

    try:
        info = api.info()
        result.credits_remaining = info.get("query_credits", 0)
    except Exception:
        pass

    # Output
    write_outputs(result, txt_path=txt_path, json_path=json_path, html_path=html_path)

    if not args.quiet:
        elapsed = time.monotonic() - t0
        total_svc = sum(len(h.ports) for h in result.hosts.values())
        n_cve = sum(1 for f in result.findings if f.title.startswith("CVE-"))
        n_high = sum(1 for f in result.findings if f.severity == "high")
        n_med = sum(1 for f in result.findings if f.severity == "medium")

        _err("")
        _err(cyan("┌─ ") + bcyan("Results") + cyan(" ─────────────────────────────────────┐"))

        def _row(l_label, l_val, r_label, r_val):
            _err(cyan("│") + f"  {l_label + ':':12s} {l_val:8s}    {r_label + ':':14s} {r_val:6s}" + "  " + cyan("│"))

        _row("Hosts", str(len(result.hosts)), "Unique Ports", str(len(result.port_map)))
        _row("Services", str(total_svc), "Findings", str(len(result.findings)))
        rem = str(result.credits_remaining) if result.credits_remaining is not None else "?"
        _row("Credits", f"{credits_used} used", "Remaining", rem)
        _row("Duration", f"{elapsed:.1f}s", "Mode", result.mode)
        if n_cve:
            cve_str = f"{n_cve} CVE" + ("s" if n_cve != 1 else "") + " mapped"
            _err(cyan("│") + f"  {bred('🔥')}  {bred(cve_str)}" + " " * max(1, 36 - len(cve_str)) + cyan("│"))
        if n_high:
            _err(cyan("│") + f"  {bred('⚠')}  {bred(str(n_high))} {red('HIGH severity finding' + ('s' if n_high != 1 else ''))}" + " " * 20 + cyan("│"))
        if n_med:
            _err(cyan("│") + f"  {byellow('●')}  {byellow(str(n_med))} {yellow('MEDIUM severity finding' + ('s' if n_med != 1 else ''))}" + " " * 18 + cyan("│"))
        _err(cyan("└──────────────────────────────────────────────┘"))

        wrote: list[str] = []
        for path in [txt_path, json_path, html_path]:
            if path and path != "-":
                wrote.append(path)
        if wrote:
            _err(f"{bgreen('[+]')} Wrote: {', '.join(green(p) for p in wrote)}")


def _is_ip(s: str) -> bool:
    try:
        import ipaddress
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False
