from typing import Any, Dict, List, Set

import dns.resolver
import requests

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter, retry_with_backoff


class PassiveSubdomainModule(BaseModule):
    """Discovers subdomains passively using Certificate Transparency (crt.sh)."""

    name = "subdomain_passive"
    description = "Passive subdomain enumeration via crt.sh"
    category = "subdomain"

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        dns_cfg = self.config.get("dns", {})

        timeout = float(general_cfg.get("timeout", 10))
        retries = int(general_cfg.get("retries", 3))
        backoff = float(general_cfg.get("backoff_factor", 1.5))
        user_agent = general_cfg.get("user_agent", "ReconKit/0.1.0")
        nameservers = dns_cfg.get("nameservers", ["1.1.1.1", "8.8.8.8"])

        limiter = RateLimiter(float(general_cfg.get("rate_limit", 2.0)))
        limiter.wait()

        @retry_with_backoff(
            retries=retries,
            backoff_factor=backoff,
            exceptions=(requests.RequestException, ValueError),
        )
        def _fetch_crtsh() -> List[Dict[str, Any]]:
            url = f"https://crt.sh/?q=%25.{target}&output=json"
            headers = {"User-Agent": user_agent}
            resp = requests.get(url, headers=headers, timeout=max(timeout, 15))
            resp.raise_for_status()
            return resp.json()

        raw_entries: List[Dict[str, Any]] = []
        try:
            raw_entries = _fetch_crtsh()
        except Exception as exc:
            self.logger.warning(f"[subdomain_passive] crt.sh lookup failed: {exc}")
            return {"subdomains": []}

        found_hosts: Set[str] = set()
        for entry in raw_entries:
            name_value = str(entry.get("name_value", ""))
            for line in name_value.splitlines():
                host = line.strip().lower().lstrip("*.")
                if host == target or host.endswith(f".{target}"):
                    found_hosts.add(host)

        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = nameservers
        resolver.timeout = min(timeout, 5.0)
        resolver.lifetime = min(timeout, 5.0)

        subdomains: List[Dict[str, str]] = []
        for host in sorted(found_hosts):
            ip_addr = ""
            try:
                answers = resolver.resolve(host, "A")
                ip_addr = answers[0].to_text()
            except Exception:
                ip_addr = ""

            subdomains.append(
                {
                    "host": host,
                    "ip": ip_addr,
                    "source": "crt.sh",
                }
            )

        self.logger.info(
            f"[subdomain_passive] Discovered {len(subdomains)} unique subdomains via crt.sh"
        )
        return {"subdomains": subdomains}
