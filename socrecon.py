#!/usr/bin/env python3
"""
SOCRecon — IOC Enrichment Tool
Interactive launcher
"""

import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule

from ioc_enricher.detector import detect_ioc_type
from ioc_enricher.enricher import enrich
from ioc_enricher.reporter import render_rich, render_plain, save_report
from ioc_enricher.config import load_config

console = Console()

BANNER = r"""
 ____   ___  ____ ____
/ ___| / _ \/ ___|  _ \ ___  ___ ___  _ __
\___ \| | | | |   | |_) / _ \/ __/ _ \| '_ \
 ___) | |_| | |___| _ <  __/ (_| (_) | | | |
|____/ \___/ \____|_| \_\___|\___\___/|_| |_|
"""

VERSION  = "v1.0.0"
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


def prompt_ioc() -> str:
    console.print("  Enter an IOC to investigate, or [dim]'q'[/dim] to quit.\n")
    return console.input("  [bold cyan]>[/bold cyan] ").strip()


def prompt_options() -> dict:
    save  = console.input("\n  [dim]Save report to file? (y/N):[/dim] ").strip().lower()
    plain = console.input("  [dim]Plain text output?   (y/N):[/dim] ").strip().lower()
    return {"save": save == "y", "plain": plain == "y"}


def run_once(ioc: str, config: dict, options: dict):
    ioc_type = detect_ioc_type(ioc)

    if ioc_type == "unknown":
        console.print(f"\n  [red][!][/red] Could not identify IOC type for: [bold]{ioc}[/bold]")
        console.print("  [dim]Expected: IP, domain, URL, MD5, SHA1, or SHA256[/dim]\n")
        return

    console.print(f"\n  [dim]Detected:[/dim] [bold cyan]{ioc_type.upper()}[/bold cyan]  — querying all sources...\n")

    results = enrich(ioc, ioc_type, config)

    if options.get("plain"):
        print(render_plain(ioc, ioc_type, results))
    else:
        render_rich(ioc, ioc_type, results)

    if options.get("save"):
        save_report(ioc, ioc_type, results, config)


def main():
    config_path = Path(__file__).parent / "config.yaml"
    config = load_config(str(config_path))

    print_banner()

    while True:
        ioc = prompt_ioc()

        if not ioc:
            continue

        if ioc.lower() in ("q", "quit", "exit"):
            console.print("\n  [dim]Exiting SOCRecon. Stay vigilant.[/dim]\n")
            sys.exit(0)

        options = prompt_options()
        run_once(ioc, config, options)

        console.print()
        console.print(Rule(style="dim cyan"))
        console.print()


if __name__ == "__main__":
    main()
