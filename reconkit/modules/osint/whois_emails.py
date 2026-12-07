import re
from typing import Any, Dict, List, Set

import httpx
import whois

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter

EMAIL_REGEX = re.compile(
    r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
)


class OSINTModule(BaseModule):
    """Collects domain WHOIS registration details and public email addresses."""

    name = "osint"
    description = "WHOIS metadata lookup and public email harvesting"
    category = "osint"

    @staticmethod
    def _serialize_date(value: Any) -> str:
        if isinstance(value, list) and value:
            value = value[0]
        return str(value) if value else ""

    def _fetch_whois(self, target: str) -> Dict[str, Any]:
        try:
            data = whois.whois(target)
            raw_emails = data.get("emails") or []
            if isinstance(raw_emails, str):
                raw_emails = [raw_emails]

            name_servers = data.get("name_servers") or []
            if isinstance(name_servers, str):
                name_servers = [name_servers]

            return {
                "registrar": str(data.get("registrar") or ""),
                "creation_date": self._serialize_date(data.get("creation_date")),
                "expiration_date": self._serialize_date(data.get("expiration_date")),
                "updated_date": self._serialize_date(data.get("updated_date")),
                "name_servers": sorted({ns.lower() for ns in name_servers if ns}),
                "whois_emails": sorted({e.lower() for e in raw_emails if e}),
            }
        except Exception as exc:
            self.logger.warning(f"[osint] WHOIS lookup failed for {target}: {exc}")
            return {}

    def _harvest_page_emails(
        self, target: str, timeout: float, user_agent: str, limiter: RateLimiter
    ) -> Set[str]:
        found: Set[str] = set()
        candidate_urls = [
            f"https://{target}",
            f"https://{target}/contact",
            f"http://{target}",
        ]
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            verify=False,
            headers={"User-Agent": user_agent},
        ) as client:
            for url in candidate_urls:
                limiter.wait()
                try:
                    resp = client.get(url)
                    for match in EMAIL_REGEX.findall(resp.text):
                        cleaned = match.lower().strip(".")
                        if not cleaned.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js")):
                            found.add(cleaned)
                except Exception:
                    continue
        return found

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        timeout = float(general_cfg.get("timeout", 8.0))
        rate_limit = float(general_cfg.get("rate_limit", 2.0))
        user_agent = general_cfg.get("user_agent", "ReconKit/0.1.0")

        limiter = RateLimiter(rate_limit)
        whois_info = self._fetch_whois(target)

        emails: Set[str] = set(whois_info.get("whois_emails", []))
        emails.update(self._harvest_page_emails(target, timeout, user_agent, limiter))

        sorted_emails: List[str] = sorted(emails)
        self.logger.info(
            f"[osint] WHOIS registrar='{whois_info.get('registrar', '')}', emails_found={len(sorted_emails)}"
        )

        return {
            "osint": {
                "whois": whois_info,
                "emails": sorted_emails,
            }
        }
