"""Renders enrichment results as rich terminal output or plain text."""

import json
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import box
from rich.rule import Rule

console = Console()


def _threat_colour(score: int) -> str:
    if score >= 75:
        return "bold red"
    if score >= 40:
        return "bold yellow"
    return "bold green"


def _yes_no(val, true_str="Yes", false_str="No") -> str:
    if val is True:
        return f"[red]{true_str}[/red]"
    if val is False:
        return f"[green]{false_str}[/green]"
    return str(val) if val is not None else "—"


def _list_or_dash(val) -> str:
    if val is None:
        return "—"
    if isinstance(val, list):
        if not val:
            return "—"
        return ", ".join(_list_or_dash(v) for v in val)
    return str(val) if str(val).strip() else "—"


def _safe(val) -> str:
    if val is None:
        return "—"
    if isinstance(val, list):
        return _list_or_dash(val)
    s = str(val).strip()
    return s if s else "—"


def _render_risk_banner(risk: dict) -> None:
    score = risk["score"]
    verdict = risk["verdict"]
    colour = risk["colour"]
    factors = risk["factors"]
    mitre = risk["mitre"]

    console.print(Panel(
        f"[{colour}]  RISK SCORE: {score}/100  —  {verdict}  [/{colour}]",
        border_style=colour.replace("bold ", ""),
        padding=(0, 2),
    ))

    if factors:
        console.print()
        console.print("  [dim]Contributing factors:[/dim]")
        for f in factors:
            console.print(f"    [dim]·[/dim] {f}")

    if mitre:
        console.print()
        console.print("  [dim]MITRE ATT&CK techniques observed:[/dim]")
        for t in mitre:
            console.print(f"    [dim]·[/dim] [yellow]{t['id']}[/yellow]  {t['name']}")
    console.print()


def _render_virustotal(data: dict) -> None:
    if "error" in data:
        console.print(f"  [red]Error:[/red] {data['error']}")
        return
    malicious = data.get("malicious", 0)
    total = data.get("total_engines", 0)
    colour = "red" if malicious > 0 else "green"
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column(style="dim", width=24)
    t.add_column()
    t.add_row("Detections",  f"[{colour}]{malicious}/{total}[/{colour}] engines")
    t.add_row("Suspicious",  _safe(data.get("suspicious", 0)))
    t.add_row("Harmless",    _safe(data.get("harmless", 0)))
    t.add_row("Reputation",  _safe(data.get("reputation")))
    t.add_row("Tags",        _list_or_dash(data.get("tags")))
    console.print(t)


def _render_abuseipdb(data: dict) -> None:
    if "error" in data:
        console.print(f"  [red]Error:[/red] {data['error']}")
        return
    score = data.get("abuse_confidence_score", 0)
    colour = _threat_colour(score)
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column(style="dim", width=24)
    t.add_column()
    t.add_row("Abuse Score",    f"[{colour}]{score}%[/{colour}]")
    t.add_row("Total Reports",  _safe(data.get("total_reports", 0)))
    t.add_row("Distinct Users", _safe(data.get("num_distinct_users", 0)))
    t.add_row("ISP",            _safe(data.get("isp")))
    t.add_row("Country",        _safe(data.get("country_code")))
    t.add_row("Usage Type",     _safe(data.get("usage_type")))
    t.add_row("Whitelisted",    _yes_no(data.get("is_whitelisted"), "Yes", "No"))
    t.add_row("Last Reported",  _safe(data.get("last_reported_at")))
    console.print(t)


def _render_shodan(data: dict) -> None:
    if "error" in data:
        console.print(f"  [red]Error:[/red] {data['error']}")
        return
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column(style="dim", width=24)
    t.add_column()
    t.add_row("Org",        _safe(data.get("org")))
    t.add_row("ISP",        _safe(data.get("isp")))
    t.add_row("ASN",        _safe(data.get("asn")))
    t.add_row("Country",    _safe(data.get("country")))
    t.add_row("City",       _safe(data.get("city")))
    t.add_row("OS",         _safe(data.get("os")))
    t.add_row("Open Ports", _list_or_dash(data.get("open_ports")))
    t.add_row("Hostnames",  _list_or_dash(data.get("hostnames")))
    vulns = data.get("vulns", [])
    vuln_text = ", ".join(f"[red]{v}[/red]" for v in vulns) if vulns else "[green]None[/green]"
    t.add_row("CVEs", vuln_text)
    console.print(t)
    banners = data.get("banners", [])
    if banners:
        console.print("  [dim]Service banners:[/dim]")
        bt = Table(box=box.SIMPLE, padding=(0, 2))
        bt.add_column("Port", style="cyan", width=8)
        bt.add_column("Proto", width=6)
        bt.add_column("Product")
        bt.add_column("Version")
        for b in banners:
            bt.add_row(_safe(b.get("port")), _safe(b.get("transport")), _safe(b.get("product")), _safe(b.get("version")))
        console.print(bt)


def _render_urlscan(data: dict) -> None:
    if "error" in data:
        console.print(f"  [red]Error:[/red] {data['error']}")
        return
    if data.get("source") == "new_scan_submitted":
        console.print(f"  [yellow]New scan submitted.[/yellow] Results at: {data.get('result_url')}")
        return
    malicious = data.get("malicious", False)
    colour = "red" if malicious else "green"
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column(style="dim", width=24)
    t.add_column()
    t.add_row("Verdict",     f"[{colour}]{'Malicious' if malicious else 'Clean'}[/{colour}]")
    t.add_row("Score",       _safe(data.get("score", 0)))
    t.add_row("Domain",      _safe(data.get("domain")))
    t.add_row("IP",          _safe(data.get("ip")))
    t.add_row("Country",     _safe(data.get("country")))
    t.add_row("Server",      _safe(data.get("server")))
    t.add_row("MIME Type",   _safe(data.get("mime_type")))
    t.add_row("Categories",  _list_or_dash(data.get("categories")))
    t.add_row("Tags",        _list_or_dash(data.get("tags")))
    t.add_row("Scan Time",   _safe(data.get("scan_time")))
    t.add_row("Full Report", _safe(data.get("result_url")))
    console.print(t)


def _render_otx(data: dict) -> None:
    if "error" in data:
        console.print(f"  [red]Error:[/red] {data['error']}")
        return
    pulse_count = data.get("pulse_count", 0)
    colour = "red" if pulse_count > 5 else ("yellow" if pulse_count > 0 else "green")
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column(style="dim", width=24)
    t.add_column()
    t.add_row("Pulse Count",     f"[{colour}]{pulse_count}[/{colour}]")
    t.add_row("Reputation",      _safe(data.get("reputation")))
    t.add_row("Country",         _safe(data.get("country")))
    t.add_row("ASN",             _safe(data.get("asn")))
    t.add_row("Malware Samples", _safe(data.get("malware_samples", 0)))
    console.print(t)
    pulses = data.get("pulses", [])
    if pulses:
        console.print("  [dim]Recent threat pulses:[/dim]")
        pt = Table(box=box.SIMPLE, padding=(0, 2))
        pt.add_column("Pulse Name", style="yellow")
        pt.add_column("Author", style="dim")
        pt.add_column("Tags")
        for p in pulses:
            pt.add_row(_safe(p.get("name")), _safe(p.get("author")), _list_or_dash(p.get("tags")))
        console.print(pt)


def _render_whois(data: dict) -> None:
    if "error" in data:
        console.print(f"  [red]Error:[/red] {data['error']}")
        return
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column(style="dim", width=24)
    t.add_column()
    t.add_row("Domain",       _list_or_dash(data.get("domain_name")))
    t.add_row("Registrar",    _safe(data.get("registrar")))
    t.add_row("Created",      _list_or_dash(data.get("creation_date")))
    t.add_row("Expires",      _list_or_dash(data.get("expiration_date")))
    t.add_row("Updated",      _list_or_dash(data.get("updated_date")))
    t.add_row("Name Servers", _list_or_dash(data.get("name_servers")))
    t.add_row("Org",          _safe(data.get("org")))
    t.add_row("Country",      _safe(data.get("country")))
    t.add_row("DNSSEC",       _safe(data.get("dnssec")))
    console.print(t)


SECTION_RENDERERS = {
    "virustotal": ("VirusTotal",     _render_virustotal),
    "abuseipdb":  ("AbuseIPDB",      _render_abuseipdb),
    "shodan":     ("Shodan",         _render_shodan),
    "urlscan":    ("URLScan",        _render_urlscan),
    "otx":        ("AlienVault OTX", _render_otx),
    "whois":      ("Whois",          _render_whois),
}

SOURCE_ORDER = ["virustotal", "abuseipdb", "shodan", "urlscan", "otx", "whois"]


def render_rich(ioc: str, ioc_type: str, results: dict, risk: dict = None) -> None:
    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    console.print()
    console.print(Panel(
        f"[bold white]{ioc}[/bold white]\n[dim]{ioc_type.upper()}  ·  {ts}[/dim]",
        title="[bold cyan]SOCRecon — IOC Enrichment Report[/bold cyan]",
        border_style="cyan",
        padding=(1, 4),
    ))
    if risk:
        console.print(Rule("[bold]Risk Assessment[/bold]", style="dim"))
        _render_risk_banner(risk)
    for source in SOURCE_ORDER:
        if source not in results:
            continue
        label, renderer = SECTION_RENDERERS[source]
        console.print(Rule(f"[bold]{label}[/bold]", style="dim"))
        renderer(results[source])
    console.print()


def _plain_risk(risk: dict) -> str:
    lines = [f"\n{'='*60}", "  RISK ASSESSMENT", f"{'='*60}"]
    lines.append(f"  {'Score':<28} {risk['score']}/100")
    lines.append(f"  {'Verdict':<28} {risk['verdict']}")
    if risk["factors"]:
        lines.append("\n  Contributing factors:")
        for f in risk["factors"]:
            lines.append(f"    · {f}")
    if risk["mitre"]:
        lines.append("\n  MITRE ATT&CK techniques:")
        for t in risk["mitre"]:
            lines.append(f"    · {t['id']}  {t['name']}")
    return "\n".join(lines)


def _plain_section(title: str, data: dict) -> str:
    lines = [f"\n{'='*60}", f"  {title}", f"{'='*60}"]
    if "error" in data:
        lines.append(f"  ERROR: {data['error']}")
        return "\n".join(lines)
    for k, v in data.items():
        if isinstance(v, list):
            v = ", ".join(str(i) for i in v) if v else "—"
        elif isinstance(v, dict):
            v = json.dumps(v)
        lines.append(f"  {k:<28} {v if v is not None else '—'}")
    return "\n".join(lines)


def render_plain(ioc: str, ioc_type: str, results: dict, risk: dict = None) -> str:
    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = ["="*60, "  SOCRecon — IOC ENRICHMENT REPORT", f"  IOC    : {ioc}", f"  Type   : {ioc_type.upper()}", f"  Time   : {ts}", "="*60]
    if risk:
        lines.append(_plain_risk(risk))
    for source in SOURCE_ORDER:
        if source not in results:
            continue
        label, _ = SECTION_RENDERERS[source]
        lines.append(_plain_section(label, results[source]))
    lines.append("\n" + "="*60)
    return "\n".join(lines)


def render_json(ioc: str, ioc_type: str, results: dict, risk: dict = None) -> str:
    return json.dumps({
        "ioc": ioc,
        "type": ioc_type,
        "timestamp": datetime.utcnow().isoformat(),
        "risk": risk,
        "results": results,
    }, indent=2, default=str)


def save_report(ioc: str, ioc_type: str, results: dict, config: dict, risk: dict = None) -> None:
    from ioc_enricher.config import get_setting
    output_dir = Path(get_setting(config, "output_dir", "./reports"))
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_ioc = ioc.replace("/", "_").replace(":", "_").replace(".", "_")
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = output_dir / f"{ts}_{ioc_type}_{safe_ioc}.txt"
    filename.write_text(render_plain(ioc, ioc_type, results, risk))
    console.print(f"\n[green]Report saved:[/green] {filename}")
