import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter

DEFAULT_DIR_WORDLIST = Path(__file__).resolve().parents[1] / "wordlists" / "dirs.txt"
INTERESTING_STATUS_CODES = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405}


class DirFuzzModule(BaseModule):
    """Concurrent HTTP directory and sensitive endpoint fuzzer with soft-404 filtering."""

    name = "dir_fuzz"
    description = "Concurrent web path and sensitive file discovery module"
    category = "web"

    def _get_baseline(
        self, client: httpx.Client, base_url: str
    ) -> Optional[Tuple[int, int]]:
        """Probe a random nonexistent path to detect catch-all/soft-404 responses."""
        canary_url = f"{base_url.rstrip('/')}/{uuid.uuid4().hex[:12]}"
        try:
            resp = client.get(canary_url)
            return (resp.status_code, len(resp.content))
        except Exception:
            return None

    def _probe_path(
        self,
        base_url: str,
        path: str,
        baseline: Optional[Tuple[int, int]],
        timeout: float,
        user_agent: str,
        limiter: RateLimiter,
    ) -> Optional[Dict[str, Any]]:
        limiter.wait()
        clean_path = path.lstrip("/")
        full_url = f"{base_url.rstrip('/')}/{clean_path}"
        try:
            with httpx.Client(
                timeout=timeout,
                follow_redirects=False,
                verify=False,
                headers={"User-Agent": user_agent},
            ) as client:
                resp = client.get(full_url)
                if resp.status_code not in INTERESTING_STATUS_CODES:
                    return None

                content_len = len(resp.content)
                if baseline is not None:
                    base_status, base_len = baseline
                    if resp.status_code == base_status and abs(content_len - base_len) <= 32:
                        return None

                return {
                    "url": full_url,
                    "path": f"/{clean_path}",
                    "status_code": resp.status_code,
                    "content_length": content_len,
                    "redirect": resp.headers.get("location", ""),
                }
        except Exception:
            return None

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        web_cfg = self.config.get("web", {})

        timeout = min(float(general_cfg.get("timeout", 6.0)), 6.0)
        threads = int(general_cfg.get("threads", 10))
        rate_limit = max(float(general_cfg.get("rate_limit", 10.0)), 10.0)
        user_agent = general_cfg.get("user_agent", "ReconKit/0.2.0")

        wordlist_path = Path(web_cfg.get("dir_wordlist", DEFAULT_DIR_WORDLIST))
        if not wordlist_path.is_file():
            self.logger.warning(f"[dir_fuzz] Wordlist not found at {wordlist_path}")
            return {"directories": []}

        paths = [
            line.strip()
            for line in wordlist_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]

        live_bases = sorted(
            {
                entry["url"].rstrip("/")
                for entry in context.get("http", [])
                if entry.get("url")
            }
            or {f"https://{target}"}
        )

        baselines: Dict[str, Optional[Tuple[int, int]]] = {}
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=False,
            headers={"User-Agent": user_agent},
        ) as client:
            for base in live_bases:
                baselines[base] = self._get_baseline(client, base)

        limiter = RateLimiter(rate_limit)
        findings: List[Dict[str, Any]] = []

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {
                executor.submit(
                    self._probe_path,
                    base,
                    path,
                    baselines.get(base),
                    timeout,
                    user_agent,
                    limiter,
                ): (base, path)
                for base in live_bases
                for path in paths
            }
            for future in as_completed(futures):
                result = future.result()
                if result:
                    findings.append(result)

        findings.sort(key=lambda item: item["url"])
        self.logger.info(
            f"[dir_fuzz] Probed {len(paths)} path(s) across {len(live_bases)} base URL(s); found {len(findings)} hit(s)"
        )
        return {"directories": findings}
