import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter


class SSLInfoModule(BaseModule):
    """Inspects TLS/SSL certificates for issuer, subject, validity, and SANs."""

    name = "ssl_info"
    description = "TLS/SSL certificate metadata, expiry, and SAN inspector"
    category = "network"

    @staticmethod
    def _flatten_x509_name(field_tuples: Any) -> Dict[str, str]:
        result: Dict[str, str] = {}
        for rdn in field_tuples or ():
            for key, value in rdn:
                result[key] = value
        return result

    def _inspect_host(
        self, host: str, port: int, timeout: float, limiter: RateLimiter
    ) -> Optional[Dict[str, Any]]:
        limiter.wait()
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
                    tls_version = tls_sock.version() or ""
                    cipher_info = tls_sock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else ""

            if not cert:
                return None

            subject = self._flatten_x509_name(cert.get("subject"))
            issuer = self._flatten_x509_name(cert.get("issuer"))

            not_before = cert.get("notBefore", "")
            not_after = cert.get("notAfter", "")
            days_remaining: Optional[int] = None
            if not_after:
                expiry_dt = datetime.strptime(
                    not_after, "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                days_remaining = (expiry_dt - datetime.now(timezone.utc)).days

            sans = sorted(
                {
                    value
                    for kind, value in cert.get("subjectAltName", ())
                    if kind == "DNS"
                }
            )

            return {
                "host": host,
                "port": port,
                "tls_version": tls_version,
                "cipher": cipher_name,
                "common_name": subject.get("commonName", ""),
                "issuer": issuer.get("organizationName")
                or issuer.get("commonName", ""),
                "not_before": not_before,
                "not_after": not_after,
                "days_remaining": days_remaining,
                "sans": sans,
            }
        except Exception:
            return None

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        timeout = min(float(general_cfg.get("timeout", 5.0)), 5.0)
        threads = int(general_cfg.get("threads", 10))
        rate_limit = float(general_cfg.get("rate_limit", 5.0))

        hosts = sorted(
            {
                entry["host"]
                for entry in context.get("subdomains", [])
                if entry.get("host")
            }
            or {target}
        )

        limiter = RateLimiter(rate_limit)
        certs: List[Dict[str, Any]] = []

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {
                executor.submit(self._inspect_host, h, 443, timeout, limiter): h
                for h in hosts
            }
            for future in as_completed(futures):
                result = future.result()
                if result:
                    certs.append(result)

        certs.sort(key=lambda item: item["host"])
        self.logger.info(
            f"[ssl_info] Inspected {len(hosts)} host(s); retrieved {len(certs)} TLS certificate(s)"
        )
        return {"ssl": certs}
