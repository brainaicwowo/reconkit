import os
from pathlib import Path
from typing import Any, Dict, Optional

import yaml


DEFAULT_CONFIG: Dict[str, Any] = {
    "general": {
        "timeout": 10,
        "retries": 3,
        "backoff_factor": 1.5,
        "rate_limit": 2.0,
        "threads": 10,
        "user_agent": "ReconKit/0.1.0 (+https://github.com/brainaicwowo/reconkit)",
    },
    "dns": {
        "nameservers": ["1.1.1.1", "8.8.8.8"],
    },
    "ports": {
        "default_ports": [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080, 8443],
    },
    "api_keys": {
        "virustotal": "",
        "shodan": "",
        "censys_id": "",
        "censys_secret": "",
    },
}


def load_config(config_path: Optional[str] = "config.yaml") -> Dict[str, Any]:
    """Load YAML configuration merged with defaults and environment overrides."""
    config: Dict[str, Any] = {
        section: values.copy() if isinstance(values, dict) else values
        for section, values in DEFAULT_CONFIG.items()
    }

    if config_path and Path(config_path).is_file():
        with open(config_path, "r", encoding="utf-8") as f:
            user_config = yaml.safe_load(f) or {}

        for section, values in user_config.items():
            if isinstance(values, dict) and isinstance(config.get(section), dict):
                config[section].update(values)
            else:
                config[section] = values

    env_key_map = {
        "virustotal": "RECONKIT_VT_API_KEY",
        "shodan": "RECONKIT_SHODAN_API_KEY",
        "censys_id": "RECONKIT_CENSYS_ID",
        "censys_secret": "RECONKIT_CENSYS_SECRET",
    }
    for key_name, env_var in env_key_map.items():
        env_val = os.getenv(env_var)
        if env_val:
            config["api_keys"][key_name] = env_val

    return config
