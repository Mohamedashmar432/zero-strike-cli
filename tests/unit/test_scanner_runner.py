from pathlib import Path
from unittest.mock import MagicMock

from src.scanners.runner import ScannerRunner
from src.schemas.finding import RawFinding


def _make_scanner(name: str, findings: list[RawFinding]) -> MagicMock:
    scanner = MagicMock()
    scanner.name = name
    scanner.scan.return_value = findings
    return scanner


def test_run_all_combines_findings(tmp_path: Path):
    f1 = RawFinding(scanner="semgrep", severity="HIGH", title="SQLi", description="d", file="a.py")
    f2 = RawFinding(scanner="gitleaks", severity="CRITICAL", title="Secret", description="d", file="b.py")

    runner = ScannerRunner(scanners=[_make_scanner("semgrep", [f1]), _make_scanner("gitleaks", [f2])])
    results = runner.run_all(tmp_path)

    assert len(results) == 2
    titles = {f.title for f in results}
    assert "SQLi" in titles
    assert "Secret" in titles


def test_run_all_handles_scanner_failure(tmp_path: Path):
    good_scanner = _make_scanner("semgrep", [RawFinding(scanner="semgrep", severity="LOW", title="t", description="d", file="f")])
    bad_scanner = MagicMock()
    bad_scanner.name = "broken"
    bad_scanner.scan.side_effect = RuntimeError("scanner crashed")

    runner = ScannerRunner(scanners=[good_scanner, bad_scanner])
    results = runner.run_all(tmp_path)

    assert len(results) == 1  # only good scanner's findings
