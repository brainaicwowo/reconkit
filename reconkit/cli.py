import argparse
import json
import logging
from typing import List, Optional

from reconkit.core.config import load_config
from reconkit.core.engine import ReconEngine
from reconkit.core.logger import setup_logger
from reconkit.core.reporter import (
    print_summary_table,
    save_csv_report,
    save_html_report,
    save_json_report,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconkit",
        description="Modular Web Reconnaissance & OSINT Automation Tool",
    )
    parser.add_argument(
        "-d",
        "--domain",
        help="Target root domain (e.g., example.com)",
    )
    parser.add_argument(
        "-m",
        "--modules",
        default="all",
        help="Comma-separated modules to run or 'all' (default: all)",
    )
    parser.add_argument(
        "-o",
        "--out",
        default=None,
        help="Output base filename without extension (writes <out>.json, <out>.csv, and <out>.html)",
    )
    parser.add_argument(
        "-c",
        "--config",
        default="config.yaml",
        help="Path to YAML configuration file (default: config.yaml)",
    )
    parser.add_argument(
        "-l",
        "--list-modules",
        action="store_true",
        help="List all registered reconnaissance modules and exit",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    return parser


def run_cli(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    log_level = logging.DEBUG if args.verbose else logging.INFO
    logger = setup_logger(level=log_level)

    config = load_config(args.config)
    engine = ReconEngine(config=config, logger=logger)

    if args.list_modules:
        print("Available modules:", ", ".join(engine.available_modules()))
        return 0

    if not args.domain:
        parser.error("the following arguments are required: -d/--domain")

    selected = [m.strip() for m in args.modules.split(",") if m.strip()]

    try:
        report = engine.run(target=args.domain, selected_modules=selected)
    except ValueError as exc:
        logger.error(str(exc))
        return 1

    print_summary_table(report)

    if args.out:
        json_path = save_json_report(report, args.out)
        csv_path = save_csv_report(report, args.out)
        html_path = save_html_report(report, args.out)
        logger.info(f"Saved JSON report to {json_path}")
        logger.info(f"Saved CSV report to {csv_path}")
        logger.info(f"Saved HTML report to {html_path}")
    else:
        print(json.dumps(report, indent=2))

    return 0
