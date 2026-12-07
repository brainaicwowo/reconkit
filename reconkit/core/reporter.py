import csv
import html
import json
from pathlib import Path
from typing import Any, Dict, List

from rich.console import Console
from rich.table import Table


def _ensure_parent(output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)


def save_json_report(report: Dict[str, Any], base_path: str) -> Path:
    path = Path(base_path)
    if path.suffix.lower() != ".json":
        path = path.with_suffix(".json")
    _ensure_parent(path)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def save_csv_report(report: Dict[str, Any], base_path: str) -> Path:
    path = Path(base_path)
    if path.suffix.lower() != ".csv":
        path = path.with_suffix(".csv")
    _ensure_parent(path)

    results = report.get("results", {})
    rows: List[Dict[str, Any]] = []

    for rtype, values in results.get("dns", {}).items():
        for val in values:
            rows.append(
                {
                    "category": "dns",
                    "item": rtype,
                    "detail": val,
                    "extra": "",
                }
            )

    for sub in results.get("subdomains", []):
        rows.append(
            {
                "category": "subdomain",
                "item": sub.get("host", ""),
                "detail": sub.get("ip", ""),
                "extra": sub.get("source", ""),
            }
        )

    for svc in results.get("services", []):
        rows.append(
            {
                "category": "service",
                "item": f"{svc.get('host', '')}:{svc.get('port', '')}",
                "detail": svc.get("service", ""),
                "extra": svc.get("banner", ""),
            }
        )

    for cert in results.get("ssl", []):
        rows.append(
            {
                "category": "ssl",
                "item": f"{cert.get('host', '')}:{cert.get('port', 443)}",
                "detail": f"{cert.get('tls_version', '')} | Issuer: {cert.get('issuer', '')}",
                "extra": f"Expires in {cert.get('days_remaining', '')}d ({cert.get('not_after', '')})",
            }
        )

    for endpoint in results.get("http", []):
        rows.append(
            {
                "category": "http",
                "item": endpoint.get("url", ""),
                "detail": f"status={endpoint.get('status_code', '')} title={endpoint.get('title', '')}",
                "extra": ", ".join(endpoint.get("technologies", [])),
            }
        )

    for finding in results.get("directories", []):
        rows.append(
            {
                "category": "directory",
                "item": finding.get("url", ""),
                "detail": f"status={finding.get('status_code', '')}",
                "extra": f"bytes={finding.get('content_length', '')}",
            }
        )

    for email in results.get("osint", {}).get("emails", []):
        rows.append(
            {
                "category": "osint_email",
                "item": email,
                "detail": "",
                "extra": "",
            }
        )

    fieldnames = ["category", "item", "detail", "extra"]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return path


def save_html_report(report: Dict[str, Any], base_path: str) -> Path:
    path = Path(base_path)
    if path.suffix.lower() != ".html":
        path = path.with_suffix(".html")
    _ensure_parent(path)

    target = html.escape(str(report.get("target", "")))
    scan_time = html.escape(str(report.get("scan_time", "")))
    modules = html.escape(", ".join(report.get("modules_run", [])))
    results = report.get("results", {})

    dns_rows = "".join(
        f"<tr><td>{html.escape(rtype)}</td><td>{html.escape(val)}</td></tr>"
        for rtype, vals in results.get("dns", {}).items()
        for val in vals
    ) or "<tr><td colspan='2'>No DNS records collected</td></tr>"

    sub_rows = "".join(
        f"<tr><td>{html.escape(s.get('host', ''))}</td>"
        f"<td>{html.escape(s.get('ip', '') or '-')}</td>"
        f"<td>{html.escape(s.get('source', ''))}</td></tr>"
        for s in results.get("subdomains", [])
    ) or "<tr><td colspan='3'>No subdomains discovered</td></tr>"

    svc_rows = "".join(
        f"<tr><td>{html.escape(s.get('host', ''))}</td>"
        f"<td>{s.get('port', '')}</td>"
        f"<td>{html.escape(s.get('service', ''))}</td>"
        f"<td>{html.escape(s.get('banner', '') or '-')}</td></tr>"
        for s in results.get("services", [])
    ) or "<tr><td colspan='4'>No open ports found</td></tr>"

    ssl_rows = "".join(
        f"<tr><td>{html.escape(c.get('host', ''))}</td>"
        f"<td>{html.escape(c.get('tls_version', ''))}</td>"
        f"<td>{html.escape(c.get('issuer', ''))}</td>"
        f"<td>{c.get('days_remaining', '-')}d ({html.escape(c.get('not_after', ''))})</td>"
        f"<td>{html.escape(', '.join(c.get('sans', [])))}</td></tr>"
        for c in results.get("ssl", [])
    ) or "<tr><td colspan='5'>No TLS certificates inspected</td></tr>"

    http_rows = "".join(
        f"<tr><td>{html.escape(h.get('url', ''))}</td>"
        f"<td>{h.get('status_code', '')}</td>"
        f"<td>{html.escape(h.get('title', '') or '-')}</td>"
        f"<td>{html.escape(', '.join(h.get('technologies', [])) or '-')}</td></tr>"
        for h in results.get("http", [])
    ) or "<tr><td colspan='4'>No HTTP endpoints responded</td></tr>"

    dir_rows = "".join(
        f"<tr><td>{html.escape(d.get('url', ''))}</td>"
        f"<td>{d.get('status_code', '')}</td>"
        f"<td>{d.get('content_length', '')}</td>"
        f"<td>{html.escape(d.get('redirect', '') or '-')}</td></tr>"
        for d in results.get("directories", [])
    ) or "<tr><td colspan='4'>No hidden paths discovered</td></tr>"

    emails = results.get("osint", {}).get("emails", [])
    email_rows = "".join(
        f"<tr><td>{html.escape(e)}</td></tr>" for e in emails
    ) or "<tr><td>No public emails found</td></tr>"

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ReconKit Report — {target}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0d1117; color: #c9d1d9; margin: 2rem; }}
  h1, h2 {{ color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 0.4rem; }}
  .meta {{ background: #161b22; padding: 1rem; border-radius: 6px; border: 1px solid #30363d; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 2rem; background: #161b22; }}
  th, td {{ text-align: left; padding: 0.6rem 0.8rem; border: 1px solid #30363d; font-size: 0.9rem; }}
  th {{ background: #21262d; color: #f0f6fc; }}
</style>
</head>
<body>
  <h1>ReconKit Reconnaissance Report — {target}</h1>
  <div class="meta">
    <strong>Target:</strong> {target} &nbsp;|&nbsp;
    <strong>Scan Time (UTC):</strong> {scan_time} &nbsp;|&nbsp;
    <strong>Modules Run:</strong> {modules}
  </div>

  <h2>DNS Records</h2>
  <table><tr><th>Type</th><th>Value</th></tr>{dns_rows}</table>

  <h2>Subdomains</h2>
  <table><tr><th>Host</th><th>IP</th><th>Source</th></tr>{sub_rows}</table>

  <h2>Open Ports &amp; Services</h2>
  <table><tr><th>Host</th><th>Port</th><th>Service</th><th>Banner</th></tr>{svc_rows}</table>

  <h2>SSL / TLS Certificates</h2>
  <table><tr><th>Host</th><th>TLS</th><th>Issuer</th><th>Expiry</th><th>SANs</th></tr>{ssl_rows}</table>

  <h2>HTTP / HTTPS Endpoints</h2>
  <table><tr><th>URL</th><th>Status</th><th>Title</th><th>Technologies</th></tr>{http_rows}</table>

  <h2>Discovered Directories &amp; Paths</h2>
  <table><tr><th>URL</th><th>Status</th><th>Bytes</th><th>Redirect</th></tr>{dir_rows}</table>

  <h2>OSINT Emails</h2>
  <table><tr><th>Email Address</th></tr>{email_rows}</table>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
    return path


def print_summary_table(report: Dict[str, Any]) -> None:
    console = Console()
    results = report.get("results", {})

    dns_dict = results.get("dns", {})
    dns_total = sum(len(v) for v in dns_dict.values())
    dns_highlight = ", ".join(f"{k}:{len(v)}" for k, v in dns_dict.items() if v) or "-"

    subs = results.get("subdomains", [])
    unique_hosts = list(dict.fromkeys(s["host"] for s in subs if s.get("host")))
    sub_highlight = ", ".join(unique_hosts[:4]) or "-"

    services = results.get("services", [])
    svc_highlight = ", ".join(f"{s['port']}/{s['service']}" for s in services[:5]) or "-"

    certs = results.get("ssl", [])
    ssl_highlight = (
        ", ".join(
            f"{c['host']} ({c.get('tls_version', '')}, {c.get('days_remaining', '?')}d)"
            for c in certs[:3]
        )
        or "-"
    )

    http_items = results.get("http", [])
    http_highlight = (
        ", ".join(f"{h['url']} [{h['status_code']}]" for h in http_items[:3]) or "-"
    )

    dirs = results.get("directories", [])
    dir_highlight = (
        ", ".join(f"{d['path']} [{d['status_code']}]" for d in dirs[:4]) or "-"
    )

    emails = results.get("osint", {}).get("emails", [])
    email_highlight = ", ".join(emails[:3]) or "-"

    table = Table(title=f"ReconKit Summary — {report.get('target', '')}")
    table.add_column("Category", style="bold cyan")
    table.add_column("Count", justify="right", style="bold magenta")
    table.add_column("Highlights", style="white")

    table.add_row("DNS Records", str(dns_total), dns_highlight)
    table.add_row("Subdomains", str(len(unique_hosts)), sub_highlight)
    table.add_row("Open Ports", str(len(services)), svc_highlight)
    table.add_row("SSL Certificates", str(len(certs)), ssl_highlight)
    table.add_row("HTTP Endpoints", str(len(http_items)), http_highlight)
    table.add_row("Discovered Paths", str(len(dirs)), dir_highlight)
    table.add_row("OSINT Emails", str(len(emails)), email_highlight)

    console.print(table)
