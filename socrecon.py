#!/usr/bin/env python3
"""
SOCRecon v2.0.0 — IOC Enrichment Tool
Interactive launcher with bulk input, JSON output, and risk scoring.
"""

import sys
import json
import argparse
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule

from ioc_enricher.detector import detect_ioc_type
from ioc_enricher.enricher import enrich
from ioc_enricher.reporter import render_rich, render_plain, render_json, save_report
from ioc_enricher.scorer import calculate_risk
from ioc_enricher.config import load_config

console = Console()

BANNER = r"""
 ____   ___  ____ ____
/ ___| / _ \/ ___|  _ \ ___  ___ ___  _ __
\___ \| | | | |   | |_) / _ \/ __/ _ \| '_ \
 ___) | |_| | |___| _ <  __/ (_| (_) | | | |
|____/ \___/ \____|_| \_\___|\___\___/|_| |_|
"""

VERSION  = "v2.0.0"
SUBTITLE = "Threat Intelligence Enrichment Tool"


def print_banner():
    console.print()
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(f"  [dim]{SUBTITLE}[/dim]   [cyan]{VERSION}[/cyan]")
    console.print()
    console.print(Rule(style="dim cyan"))
    console.print()
    console.print("  [dim]Sources  :[/dim]  VirusTotal · AbuseIPDB · Shodan · URLScan · AlienVault OTX · Whois")
    console.print("  [dim]IOC types:[/dim]  IPv4 · IPv6 · Domain · URL · MD5 · SHA1 · SHA256")
    console.print()
    console.print(Rule(style="dim cyan"))
    console.print()


def process_ioc(ioc: str, config: dict, options: dict):
    ioc = ioc.strip()
    if not ioc or ioc.startswith("#"):
        return

    ioc_type = detect_ioc_type(ioc)
    if ioc_type == "unknown":
        console.print(f"  [red][!][/red] Cannot identify IOC type: [bold]{ioc}[/bold] — skipping\n")
        return

    console.print(f"  [dim]Detected:[/dim] [bold cyan]{ioc_type.upper()}[/bold cyan]  — querying all sources...\n")

    results = enrich(ioc, ioc_type, config)
    risk = calculate_risk(results)

    if options.get("json"):
        print(render_json(ioc, ioc_type, results, risk))
    elif options.get("plain"):
        print(render_plain(ioc, ioc_type, results, risk))
    else:
        render_rich(ioc, ioc_type, results, risk)

    if options.get("save"):
        save_report(ioc, ioc_type, results, config, risk)


def run_bulk(filepath: str, config: dict, options: dict):
    path = Path(filepath)
    if not path.exists():
        console.print(f"  [red][!][/red] File not found: {filepath}")
        return

    iocs = [line.strip() for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")]

    if not iocs:
        console.print("  [yellow][!][/yellow] No IOCs found in file.")
        return

    console.print(f"  [dim]Loaded [bold]{len(iocs)}[/bold] IOC(s) from {filepath}[/dim]\n")
    console.print(Rule(style="dim cyan"))

    for ioc in iocs:
        console.print(f"\n  [bold cyan]►[/bold cyan] {ioc}\n")
        process_ioc(ioc, config, options)
        console.print(Rule(style="dim cyan"))


def interactive_loop(config: dict):
    while True:
        console.print("  Enter an IOC to investigate, or [dim]'q'[/dim] to quit.\n")
        ioc = console.input("  [bold cyan]>[/bold cyan] ").strip()

        if not ioc:
            continue

        if ioc.lower() in ("q", "quit", "exit"):
            console.print("\n  [dim]Exiting SOCRecon. Stay vigilant.[/dim]\n")
            sys.exit(0)

        save     = console.input("\n  [dim]Save report?   (y/N):[/dim] ").strip().lower() == "y"
        plain    = console.input("  [dim]Plain text?    (y/N):[/dim] ").strip().lower() == "y"
        json_out = console.input("  [dim]JSON output?   (y/N):[/dim] ").strip().lower() == "y"

        console.print()
        process_ioc(ioc, config, {"save": save, "plain": plain, "json": json_out})
        console.print()
        console.print(Rule(style="dim cyan"))
        console.print()


def parse_args():
    parser = argparse.ArgumentParser(
        prog="socrecon",
        description="SOCRecon — Threat Intelligence Enrichment Tool",
    )
    parser.add_argument("ioc", nargs="?", help="Single IOC to investigate (omit for interactive mode)")
    parser.add_argument("--file", "-f", metavar="FILE", help="File containing IOCs, one per line")
    parser.add_argument("--plain", action="store_true", help="Plain text output")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--save", action="store_true", help="Save report to file")
    parser.add_argument("--config", default=None, help="Path to config.yaml")
    return parser.parse_args()


def main():
    args = parse_args()
    config_path = args.config or str(Path(__file__).parent / "config.yaml")
    config = load_config(config_path)
    options = {"plain": args.plain, "json": args.json, "save": args.save}

    print_banner()

    if args.file:
        run_bulk(args.file, config, options)
    elif args.ioc:
        process_ioc(args.ioc, config, options)
    else:
        interactive_loop(config)


if __name__ == "__main__":
    main()
