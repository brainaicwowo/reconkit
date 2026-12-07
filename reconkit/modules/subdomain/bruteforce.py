import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import dns.resolver

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter

DEFAULT_WORDLIST = Path(__file__).resolve().parents[2] / "wordlists" / "subdomains.txt"


class BruteforceSubdomainModule(BaseModule):
    """Performs concurrent wordlist-based DNS subdomain bruteforcing."""

    name = "subdomain_bruteforce"
    description = "Wordlist-based DNS subdomain bruteforcer"
    category = "subdomain"

    def _create_resolver(self, nameservers: List[str], timeout: float) -> dns.resolver.Resolver:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = nameservers
        resolver.timeout = timeout
        resolver.lifetime = timeout
        return resolver

    def _detect_wildcard_ips(
        self, target: str, resolver: dns.resolver.Resolver
    ) -> Set[str]:
        """Resolve a random nonexistent subdomain to detect wildcard DNS."""
        wildcard_ips: Set[str] = set()
        canary = f"{uuid.uuid4().hex[:12]}.{target}"
        try:
            answers = resolver.resolve(canary, "A")
            for rdata in answers:
                wildcard_ips.add(rdata.to_text())
        except Exception:
            pass
        return wildcard_ips

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        dns_cfg = self.config.get("dns", {})

        timeout = float(general_cfg.get("timeout", 5))
        threads = int(general_cfg.get("threads", 10))
        rate_limit = float(general_cfg.get("rate_limit", 10.0))
        nameservers = dns_cfg.get("nameservers", ["1.1.1.1", "8.8.8.8"])

        wordlist_path = Path(dns_cfg.get("wordlist", DEFAULT_WORDLIST))
        if not wordlist_path.is_file():
            self.logger.warning(
                f"[subdomain_bruteforce] Wordlist not found at {wordlist_path}"
            )
            return {"subdomains": []}

        words = [
            line.strip().lower()
            for line in wordlist_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]

        base_resolver = self._create_resolver(nameservers, min(timeout, 5.0))
        wildcard_ips = self._detect_wildcard_ips(target, base_resolver)
        if wildcard_ips:
            self.logger.info(
                f"[subdomain_bruteforce] Wildcard DNS detected ({', '.join(wildcard_ips)}); filtering."
            )

        limiter = RateLimiter(max(rate_limit, 10.0))
        discovered: List[Dict[str, str]] = []

        def _check_word(word: str) -> Optional[Dict[str, str]]:
            limiter.wait()
            fqdn = f"{word}.{target}"
            resolver = self._create_resolver(nameservers, min(timeout, 5.0))
            try:
                answers = resolver.resolve(fqdn, "A")
                ips = [rdata.to_text() for rdata in answers]
                if wildcard_ips and set(ips).issubset(wildcard_ips):
                    return None
                return {
                    "host": fqdn,
                    "ip": ips[0] if ips else "",
                    "source": "bruteforce",
                }
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(_check_word, w): w for w in words}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    discovered.append(result)

        discovered.sort(key=lambda item: item["host"])
        self.logger.info(
            f"[subdomain_bruteforce] Found {len(discovered)} live subdomains via bruteforce"
        )
        return {"subdomains": discovered}
