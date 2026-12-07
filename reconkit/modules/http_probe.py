from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

import httpx
from bs4 import BeautifulSoup

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter


class HTTPProbeModule(BaseModule):
    """Probes live HTTP/HTTPS services for status codes, titles, headers, and tech stack."""

    name = "http"
    description = "HTTP/HTTPS status, header, title, and technology probe"
    category = "web"

    def _detect_technologies(
        self, headers: httpx.Headers, html: str
    ) -> List[str]:
        tech: List[str] = []
        server = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")
        if server:
            tech.append(f"Server: {server}")
        if powered_by:
            tech.append(f"Powered-By: {powered_by}")

        lower_html = html.lower()
        signatures = {
            "WordPress": "wp-content",
            "Drupal": "drupal.settings",
            "Joomla": "joomla!",
            "React": "__react",
            "Next.js": "_next/static",
            "Vue.js": "__vue__",
            "Cloudflare": "cf-ray",
        }
        headers_blob = " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
        for label, marker in signatures.items():
            if marker in lower_html or marker in headers_blob:
                tech.append(label)

        return sorted(set(tech))

    def _probe_url(
        self,
        url: str,
        timeout: float,
        user_agent: str,
        limiter: RateLimiter,
    ) -> Optional[Dict[str, Any]]:
        limiter.wait()
        try:
            with httpx.Client(
                timeout=timeout,
                follow_redirects=True,
                verify=False,
                headers={"User-Agent": user_agent},
            ) as client:
                resp = client.get(url)
                title = ""
                content_type = resp.headers.get("content-type", "")
                if "text/html" in content_type.lower():
                    soup = BeautifulSoup(resp.text, "html.parser")
                    if soup.title and soup.title.string:
                        title = soup.title.string.strip()[:120]

                return {
                    "url": str(resp.url),
                    "requested_url": url,
                    "status_code": resp.status_code,
                    "title": title,
                    "server": resp.headers.get("server", ""),
                    "content_length": len(resp.content),
                    "technologies": self._detect_technologies(resp.headers, resp.text),
                }
        except Exception:
            return None

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        timeout = float(general_cfg.get("timeout", 8.0))
        threads = int(general_cfg.get("threads", 10))
        rate_limit = float(general_cfg.get("rate_limit", 5.0))
        user_agent = general_cfg.get("user_agent", "ReconKit/0.1.0")

        hosts = sorted(
            {
                entry["host"]
                for entry in context.get("subdomains", [])
                if entry.get("host")
            }
            or {target}
        )

        urls: List[str] = []
        for host in hosts:
            urls.append(f"https://{host}")
            urls.append(f"http://{host}")

        limiter = RateLimiter(rate_limit)
        probed: List[Dict[str, Any]] = []

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {
                executor.submit(self._probe_url, u, timeout, user_agent, limiter): u
                for u in urls
            }
            for future in as_completed(futures):
                result = future.result()
                if result:
                    probed.append(result)

        probed.sort(key=lambda item: item["requested_url"])
        self.logger.info(
            f"[http] Probed {len(urls)} endpoint(s); {len(probed)} responded"
        )
        return {"http": probed}
