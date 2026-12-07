from typing import Any, Dict, List

import dns.exception
import dns.resolver

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter

RECORD_TYPES: List[str] = ["A", "AAAA", "MX", "NS", "TXT"]


class DNSInfoModule(BaseModule):
    """Queries standard DNS record types (A, AAAA, MX, NS, TXT) for a target domain."""

    name = "dns"
    description = "DNS record enumeration (A, AAAA, MX, NS, TXT)"
    category = "dns"

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        dns_cfg = self.config.get("dns", {})

        timeout = float(general_cfg.get("timeout", 10))
        rate_limit = float(general_cfg.get("rate_limit", 2.0))
        nameservers = dns_cfg.get("nameservers", ["1.1.1.1", "8.8.8.8"])

        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = nameservers
        resolver.timeout = timeout
        resolver.lifetime = timeout

        limiter = RateLimiter(rate_limit)
        records: Dict[str, List[str]] = {rtype: [] for rtype in RECORD_TYPES}
        discovered_subdomains: List[Dict[str, str]] = []

        for rtype in RECORD_TYPES:
            limiter.wait()
            try:
                answers = resolver.resolve(target, rtype)
                for rdata in answers:
                    value = rdata.to_text().strip('"')
                    records[rtype].append(value)
                    if rtype == "A":
                        discovered_subdomains.append(
                            {
                                "host": target,
                                "ip": value,
                                "source": "dns_a",
                            }
                        )
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
                self.logger.debug(f"[dns] No {rtype} records found for {target}")
            except dns.exception.Timeout:
                self.logger.warning(f"[dns] Timeout querying {rtype} for {target}")
            except Exception as exc:
                self.logger.error(f"[dns] Error querying {rtype} for {target}: {exc}")

        self.logger.info(
            f"[dns] Collected records for {target}: "
            + ", ".join(f"{k}={len(v)}" for k, v in records.items())
        )

        return {
            "dns": records,
            "subdomains": discovered_subdomains,
        }
