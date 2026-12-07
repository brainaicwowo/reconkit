import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Type

from reconkit.core.base_module import BaseModule
from reconkit.core.utils import normalize_domain
from reconkit.modules.dir_fuzz import DirFuzzModule
from reconkit.modules.dns_info import DNSInfoModule
from reconkit.modules.http_probe import HTTPProbeModule
from reconkit.modules.osint.whois_emails import OSINTModule
from reconkit.modules.port_scan import PortScanModule
from reconkit.modules.ssl_info import SSLInfoModule
from reconkit.modules.subdomain.bruteforce import BruteforceSubdomainModule
from reconkit.modules.subdomain.passive import PassiveSubdomainModule


class DummyModule(BaseModule):
    """Lightweight test module to verify engine orchestration."""

    name = "dummy"
    description = "Dummy verification module"
    category = "test"

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        self.logger.info(f"[dummy] Running sanity check against {target}")
        return {
            "subdomains": [
                {"host": f"test.{target}", "ip": "127.0.0.1", "source": "dummy"}
            ]
        }


class ReconEngine:
    """Discovers, loads, and executes reconnaissance modules against a target."""

    def __init__(self, config: Dict[str, Any], logger: logging.Logger) -> None:
        self.config = config
        self.logger = logger
        self._registry: Dict[str, Type[BaseModule]] = {
            "dummy": DummyModule,
            "dns": DNSInfoModule,
            "subdomain_passive": PassiveSubdomainModule,
            "subdomain_bruteforce": BruteforceSubdomainModule,
            "port_scan": PortScanModule,
            "ssl_info": SSLInfoModule,
            "http": HTTPProbeModule,
            "dir_fuzz": DirFuzzModule,
            "osint": OSINTModule,
        }

    def register_module(self, module_cls: Type[BaseModule]) -> None:
        self._registry[module_cls.name] = module_cls

    def available_modules(self, include_dummy: bool = False) -> List[str]:
        if include_dummy:
            return list(self._registry.keys())
        return [name for name in self._registry if name != "dummy"]

    def run(
        self, target: str, selected_modules: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        clean_target = normalize_domain(target)
        if not selected_modules or "all" in selected_modules:
            modules_to_run = self.available_modules(include_dummy=False)
        else:
            modules_to_run = selected_modules

        scan_report: Dict[str, Any] = {
            "target": clean_target,
            "scan_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "modules_run": [],
            "results": {
                "dns": {},
                "subdomains": [],
                "services": [],
                "ssl": [],
                "http": [],
                "directories": [],
                "osint": {"whois": {}, "emails": []},
            },
        }

        for mod_name in modules_to_run:
            mod_cls = self._registry.get(mod_name)
            if not mod_cls:
                self.logger.warning(f"Unknown module '{mod_name}' — skipping.")
                continue

            module = mod_cls(config=self.config, logger=self.logger)
            self.logger.info(f"Starting module: {mod_name}")
            try:
                mod_output = module.run(clean_target, scan_report["results"])
                self._merge_results(scan_report["results"], mod_output)
                scan_report["modules_run"].append(mod_name)
            except Exception as exc:
                self.logger.error(f"Module '{mod_name}' failed: {exc}")

        return scan_report

    @staticmethod
    def _merge_results(
        target_results: Dict[str, Any], module_output: Dict[str, Any]
    ) -> None:
        for key, value in module_output.items():
            if key not in target_results:
                target_results[key] = value
            elif key == "subdomains" and isinstance(value, list):
                existing = {
                    (item.get("host"), item.get("source"))
                    for item in target_results["subdomains"]
                }
                for item in value:
                    sig = (item.get("host"), item.get("source"))
                    if sig not in existing:
                        target_results["subdomains"].append(item)
                        existing.add(sig)
            elif isinstance(target_results[key], list) and isinstance(value, list):
                target_results[key].extend(value)
            elif isinstance(target_results[key], dict) and isinstance(value, dict):
                target_results[key].update(value)
            else:
                target_results[key] = value
