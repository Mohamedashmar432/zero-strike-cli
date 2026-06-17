import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.analyzers.agent_runner import SecurityAgentRunner, _deduplicate
from src.schemas.finding import RawFinding
from src.schemas.tech_stack import TechStack


def _make_raw(scanner="semgrep", severity="HIGH", title="SQLi", file="app.py", line=10) -> RawFinding:
    return RawFinding(scanner=scanner, severity=severity, title=title, description="d", file=file, line=line)


def _scanner_result(findings: list[RawFinding], scanner_name: str = "semgrep") -> dict:
    return {
        "scanner": scanner_name,
        "total_found": len(findings),
        "returned": len(findings),
        "findings": [f.model_dump() for f in findings],
    }


def _empty_scanner_result(scanner_name: str = "semgrep") -> dict:
    return {"scanner": scanner_name, "total_found": 0, "returned": 0, "findings": []}


def _stop_response(content: str) -> MagicMock:
    msg = MagicMock()
    msg.content = content
    msg.tool_calls = None
    choice = MagicMock()
    choice.finish_reason = "stop"
    choice.message = msg
    resp = MagicMock()
    resp.choices = [choice]
    return resp


_VALID_ENRICHMENT = json.dumps({
    "executive_summary": "One high finding.",
    "findings": [{
        "index": 0,
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "cvss_score": 8.1,
        "recommendation": "Use parameterized queries.",
        "fix_example": "cursor.execute('SELECT * WHERE id = %s', (id,))",
    }],
})


class TestTwoPhaseArchitecture:
    """Finding count comes from scanners (Phase 1), not from the AI (Phase 2)."""

    def test_scanner_count_is_authoritative(self, tmp_path: Path):
        """Even if AI returns 0 findings, all scanner findings must appear in output."""
        finding = _make_raw()
        with patch("src.analyzers.tools.scanner_tools.ScannerTools.run_semgrep",
                   return_value=_scanner_result([finding])), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_gitleaks",
                   return_value=_empty_scanner_result("gitleaks")), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_osv_scanner",
                   return_value=_empty_scanner_result("osv-scanner")), \
             patch("litellm.completion", return_value=_stop_response('{"executive_summary":"ok","findings":[]}')):
            findings, _ = SecurityAgentRunner().run(repo_path=tmp_path)

        # Scanner found 1 → must have 1 result even though AI returned 0
        assert len(findings) == 1
        assert findings[0].severity == "HIGH"

    def test_severity_never_overridden_by_ai(self, tmp_path: Path):
        """AI enrichment is allowed to set CWE/OWASP but NOT override scanner severity."""
        finding = _make_raw(severity="CRITICAL")
        with patch("src.analyzers.tools.scanner_tools.ScannerTools.run_semgrep",
                   return_value=_scanner_result([finding])), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_gitleaks",
                   return_value=_empty_scanner_result("gitleaks")), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_osv_scanner",
                   return_value=_empty_scanner_result("osv-scanner")), \
             patch("litellm.completion", return_value=_stop_response(_VALID_ENRICHMENT)):
            findings, _ = SecurityAgentRunner().run(repo_path=tmp_path)

        assert findings[0].severity == "CRITICAL"   # from scanner, not AI

    def test_ai_enrichment_applied_when_present(self, tmp_path: Path):
        """When AI provides CWE/recommendation, they should appear on the finding."""
        finding = _make_raw()
        with patch("src.analyzers.tools.scanner_tools.ScannerTools.run_semgrep",
                   return_value=_scanner_result([finding])), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_gitleaks",
                   return_value=_empty_scanner_result("gitleaks")), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_osv_scanner",
                   return_value=_empty_scanner_result("osv-scanner")), \
             patch("litellm.completion", return_value=_stop_response(_VALID_ENRICHMENT)):
            findings, summary = SecurityAgentRunner().run(repo_path=tmp_path)

        assert findings[0].cwe == "CWE-89"
        assert findings[0].cvss_score == 8.1
        assert "One high finding" in summary

    def test_three_scanner_findings_all_present(self, tmp_path: Path):
        """One finding from each scanner → 3 enriched findings regardless of AI."""
        s = _make_raw("semgrep", "HIGH")
        g = _make_raw("gitleaks", "CRITICAL", title="Secret")
        o = _make_raw("osv-scanner", "MEDIUM", title="Vuln")

        enrichment = json.dumps({
            "executive_summary": "3 findings.",
            "findings": [
                {"index": 0, "cwe": "CWE-89", "recommendation": "fix"},
                {"index": 1, "cwe": "CWE-798", "recommendation": "rotate"},
                {"index": 2, "cwe": "CWE-1035", "recommendation": "update"},
            ],
        })
        with patch("src.analyzers.tools.scanner_tools.ScannerTools.run_semgrep",
                   return_value=_scanner_result([s])), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_gitleaks",
                   return_value=_scanner_result([g], "gitleaks")), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_osv_scanner",
                   return_value=_scanner_result([o], "osv-scanner")), \
             patch("litellm.completion", return_value=_stop_response(enrichment)):
            findings, _ = SecurityAgentRunner().run(repo_path=tmp_path)

        assert len(findings) == 3

    def test_no_findings_returns_empty(self, tmp_path: Path):
        with patch("src.analyzers.tools.scanner_tools.ScannerTools.run_semgrep",
                   return_value=_empty_scanner_result()), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_gitleaks",
                   return_value=_empty_scanner_result("gitleaks")), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_osv_scanner",
                   return_value=_empty_scanner_result("osv-scanner")):
            findings, summary = SecurityAgentRunner().run(repo_path=tmp_path)

        assert findings == []
        assert "No security findings" in summary

    def test_malformed_ai_json_still_returns_findings(self, tmp_path: Path):
        """If AI returns garbage JSON, we still get the scanner findings with fallback enrichment."""
        finding = _make_raw()
        with patch("src.analyzers.tools.scanner_tools.ScannerTools.run_semgrep",
                   return_value=_scanner_result([finding])), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_gitleaks",
                   return_value=_empty_scanner_result("gitleaks")), \
             patch("src.analyzers.tools.scanner_tools.ScannerTools.run_osv_scanner",
                   return_value=_empty_scanner_result("osv-scanner")), \
             patch("litellm.completion", return_value=_stop_response("this is not json")):
            findings, _ = SecurityAgentRunner().run(repo_path=tmp_path)

        assert len(findings) == 1
        assert findings[0].recommendation == "Manual review required."


class TestDeduplication:
    def test_exact_duplicate_removed(self):
        f1 = _make_raw(file="a.py", line=5, title="SQLi")
        f2 = _make_raw(file="a.py", line=5, title="SQLi")
        result = _deduplicate([f1, f2])
        assert len(result) == 1

    def test_different_lines_kept(self):
        f1 = _make_raw(file="a.py", line=5)
        f2 = _make_raw(file="a.py", line=10)
        result = _deduplicate([f1, f2])
        assert len(result) == 2

    def test_higher_severity_wins_on_duplicate(self):
        low = _make_raw(severity="LOW", file="a.py", line=5, title="same")
        high = _make_raw(severity="HIGH", file="a.py", line=5, title="same")
        result = _deduplicate([low, high])
        assert len(result) == 1
        assert result[0].severity == "HIGH"

    def test_cvss_to_risk_mapping(self):
        runner = SecurityAgentRunner()
        assert runner._cvss_to_risk(9.5) == 10
        assert runner._cvss_to_risk(7.5) == 8
        assert runner._cvss_to_risk(5.0) == 5
        assert runner._cvss_to_risk(2.0) == 2
