import csv
import json
from pathlib import Path
from typing import Any, Dict, List

from rich.console import Console
from rich.table import Table


def save_json_report(report: Dict[str, Any], output_base: str) -> Path:
    """Write the complete structured scan report to `<output_base>.json`."""
    json_path = Path(f"{output_base}.json")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return json_path


def save_csv_report(report: Dict[str, Any], output_base: str) -> Path:
    """Flatten scan findings into a unified `<output_base>.csv` table."""
    csv_path = Path(f"{output_base}.csv")
    csv_path.parent.mkdir(parents=True, exist_ok=True)

    target = report.get("target", "")
    scan_time = report.get("scan_time", "")
    results = report.get("results", {})

    rows: List[Dict[str, str]] = []

    for rtype, values in results.get("dns", {}).items():
        for val in values:
            rows.append(
                {
                    "target": target,
                    "scan_time": scan_time,
                    "category": "dns",
                    "host": target,
                    "detail": f"{rtype}: {val}",
                    "extra": "",
                }
            )

    for sub in results.get("subdomains", []):
        rows.append(
            {
                "target": target,
                "scan_time": scan_time,
                "category": "subdomain",
                "host": sub.get("host", ""),
                "detail": sub.get("ip", ""),
                "extra": f"source={sub.get('source', '')}",
            }
        )

    for svc in results.get("services", []):
        rows.append(
            {
                "target": target,
                "scan_time": scan_time,
                "category": "service",
                "host": svc.get("host", ""),
                "detail": f"{svc.get('port')}/{svc.get('protocol')} ({svc.get('service')})",
                "extra": svc.get("banner", ""),
            }
        )

    for page in results.get("http", []):
        techs = ", ".join(page.get("technologies", []))
        rows.append(
            {
                "target": target,
                "scan_time": scan_time,
                "category": "http",
                "host": page.get("url", ""),
                "detail": f"status={page.get('status_code')} title={page.get('title', '')}",
                "extra": techs,
            }
        )

    osint_data = results.get("osint", {})
    whois_data = osint_data.get("whois", {})
    if whois_data.get("registrar"):
        rows.append(
            {
                "target": target,
                "scan_time": scan_time,
                "category": "whois",
                "host": target,
                "detail": f"registrar={whois_data.get('registrar')}",
                "extra": f"expires={whois_data.get('expiration_date', '')}",
            }
        )

    for email in osint_data.get("emails", []):
        rows.append(
            {
                "target": target,
                "scan_time": scan_time,
                "category": "email",
                "host": target,
                "detail": email,
                "extra": "",
            }
        )

    fieldnames = ["target", "scan_time", "category", "host", "detail", "extra"]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return csv_path


def print_summary_table(report: Dict[str, Any]) -> None:
    """Render a clean Rich summary table of findings in the terminal."""
    console = Console()
    results = report.get("results", {})

    table = Table(title=f"ReconKit Summary — {report.get('target', '')}")
    table.add_column("Category", style="cyan", no_wrap=True)
    table.add_column("Count", style="magenta", justify="right")
    table.add_column("Highlights", style="green")

    dns_count = sum(len(v) for v in results.get("dns", {}).values())
    subs = results.get("subdomains", [])
    svcs = results.get("services", [])
    pages = results.get("http", [])
    emails = results.get("osint", {}).get("emails", [])

    table.add_row(
        "DNS Records",
        str(dns_count),
        ", ".join(f"{k}:{len(v)}" for k, v in results.get("dns", {}).items() if v) or "-",
    )
    table.add_row(
        "Subdomains",
        str(len(subs)),
        ", ".join(s.get("host", "") for s in subs[:4]) or "-",
    )
    table.add_row(
        "Open Ports",
        str(len(svcs)),
        ", ".join(f"{s.get('port')}/{s.get('service')}" for s in svcs[:5]) or "-",
    )
    table.add_row(
        "HTTP Endpoints",
        str(len(pages)),
        ", ".join(f"{p.get('url')} [{p.get('status_code')}]" for p in pages[:3]) or "-",
    )
    table.add_row(
        "OSINT Emails",
        str(len(emails)),
        ", ".join(emails[:4]) or "-",
    )

    console.print(table)
