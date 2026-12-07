import json
from pathlib import Path
import pytest

from reconkit.core.config import load_config
from reconkit.core.engine import ReconEngine
from reconkit.core.logger import setup_logger
from reconkit.core.reporter import save_csv_report, save_html_report, save_json_report
from reconkit.core.utils import normalize_domain


def test_normalize_domain_valid() -> None:
    assert normalize_domain("https://Example.COM/path") == "example.com"
    assert normalize_domain("sub.example.com:8443") == "sub.example.com"


def test_normalize_domain_invalid() -> None:
    with pytest.raises(ValueError):
        normalize_domain("not a domain")


def test_engine_dummy_and_report_export(tmp_path: Path) -> None:
    logger = setup_logger(name="reconkit_test")
    config = load_config("nonexistent.yaml")
    engine = ReconEngine(config=config, logger=logger)

    assert "ssl_info" in engine.available_modules()
    assert "dir_fuzz" in engine.available_modules()

    report = engine.run(target="example.com", selected_modules=["dummy"])
    assert report["target"] == "example.com"
    assert report["modules_run"] == ["dummy"]
    assert len(report["results"]["subdomains"]) == 1

    out_base = str(tmp_path / "sample_report")
    json_file = save_json_report(report, out_base)
    csv_file = save_csv_report(report, out_base)
    html_file = save_html_report(report, out_base)

    assert json_file.is_file()
    assert csv_file.is_file()
    assert html_file.is_file()
    assert "ReconKit Reconnaissance Report" in html_file.read_text(encoding="utf-8")

    loaded = json.loads(json_file.read_text(encoding="utf-8"))
    assert loaded["target"] == "example.com"
