import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Tuple

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import RateLimiter

COMMON_SERVICE_MAP: Dict[int, str] = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    8080: "http-proxy",
    8443: "https-alt",
}


class PortScanModule(BaseModule):
    """Concurrent TCP connect scanner with lightweight banner grabbing."""

    name = "port_scan"
    description = "Concurrent TCP port scanner and service banner grabber"
    category = "network"

    def _grab_banner(self, sock: socket.socket, host: str, port: int) -> str:
        try:
            if port in (80, 8080):
                probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii")
                sock.sendall(probe)
            data = sock.recv(1024)
            if not data:
                return ""
            first_line = data.decode("utf-8", errors="ignore").splitlines()[0].strip()
            return first_line[:120]
        except Exception:
            return ""

    def _scan_target_port(
        self, host: str, port: int, timeout: float, limiter: RateLimiter
    ) -> Optional[Dict[str, Any]]:
        limiter.wait()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((host, port)) != 0:
                    return None
                banner = self._grab_banner(sock, host, port)
                return {
                    "host": host,
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": COMMON_SERVICE_MAP.get(port, "unknown"),
                    "banner": banner,
                }
        except Exception:
            return None

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        general_cfg = self.config.get("general", {})
        ports_cfg = self.config.get("ports", {})

        timeout = min(float(general_cfg.get("timeout", 3.0)), 3.0)
        threads = int(general_cfg.get("threads", 20))
        rate_limit = max(float(general_cfg.get("rate_limit", 20.0)), 20.0)
        ports: List[int] = ports_cfg.get(
            "default_ports",
            [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080, 8443],
        )

        hosts = sorted(
            {
                entry["host"]
                for entry in context.get("subdomains", [])
                if entry.get("host")
            }
            or {target}
        )

        tasks: List[Tuple[str, int]] = [
            (host, int(port)) for host in hosts for port in ports
        ]
        limiter = RateLimiter(rate_limit)
        open_services: List[Dict[str, Any]] = []

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {
                executor.submit(self._scan_target_port, h, p, timeout, limiter): (h, p)
                for h, p in tasks
            }
            for future in as_completed(futures):
                result = future.result()
                if result:
                    open_services.append(result)

        open_services.sort(key=lambda s: (s["host"], s["port"]))
        self.logger.info(
            f"[port_scan] Found {len(open_services)} open ports across {len(hosts)} host(s)"
        )
        return {"services": open_services}
