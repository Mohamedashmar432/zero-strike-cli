import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.scanners.gitleaks import GitleaksScanner
from src.scanners.osv import OSVScanner
from src.scanners.semgrep import SemgrepScanner


def _mock_run(stdout: str, returncode: int = 0, stderr: str = ""):
    result = MagicMock()
    result.stdout = stdout
    result.stderr = stderr
    result.returncode = returncode
    return result


class TestSemgrepScanner:
    def test_parses_findings_old_severity_format(self, tmp_path: Path):
        """Semgrep < 1.x uses ERROR/WARNING/INFO."""
        output = json.dumps({
            "results": [{
                "check_id": "python.django.security.sql-injection",
                "path": "app/views.py",
                "start": {"line": 10},
                "extra": {"severity": "ERROR", "message": "SQL injection via raw query"},
            }],
            "errors": [],
        })
        with patch.object(SemgrepScanner, "_execute", return_value=_mock_run(output, returncode=1)):
            findings = SemgrepScanner()._run(tmp_path)
        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert findings[0].line == 10

    def test_parses_findings_new_severity_format(self, tmp_path: Path):
        """Semgrep >= 1.x emits HIGH/MEDIUM/LOW/CRITICAL directly."""
        output = json.dumps({
            "results": [
                {
                    "check_id": "rule.critical",
                    "path": "app.py",
                    "start": {"line": 5},
                    "extra": {"severity": "CRITICAL", "message": "Critical issue"},
                },
                {
                    "check_id": "rule.medium",
                    "path": "app.py",
                    "start": {"line": 8},
                    "extra": {"severity": "MEDIUM", "message": "Medium issue"},
                },
            ],
            "errors": [],
        })
        with patch.object(SemgrepScanner, "_execute", return_value=_mock_run(output, returncode=1)):
            findings = SemgrepScanner()._run(tmp_path)
        assert findings[0].severity == "CRITICAL"
        assert findings[1].severity == "MEDIUM"

    def test_rc2_returns_empty_with_error_log(self, tmp_path: Path):
        """Return code 2 = Semgrep internal error — return empty rather than crash."""
        with patch.object(SemgrepScanner, "_execute", return_value=_mock_run("", returncode=2, stderr="fatal error")):
            findings = SemgrepScanner()._run(tmp_path)
        assert findings == []

    def test_empty_output_returns_empty(self, tmp_path: Path):
        with patch.object(SemgrepScanner, "_execute", return_value=_mock_run("")):
            findings = SemgrepScanner()._run(tmp_path)
        assert findings == []

    def test_invalid_json_returns_empty(self, tmp_path: Path):
        with patch.object(SemgrepScanner, "_execute", return_value=_mock_run("not json")):
            findings = SemgrepScanner()._run(tmp_path)
        assert findings == []

    def test_json_with_leading_noise_is_parsed(self, tmp_path: Path):
        """Semgrep sometimes emits warning lines before the JSON blob."""
        noise = "Some warning text\n"
        payload = json.dumps({"results": [], "errors": []})
        with patch.object(SemgrepScanner, "_execute", return_value=_mock_run(noise + payload)):
            findings = SemgrepScanner()._run(tmp_path)
        assert findings == []

    def test_language_adds_extra_configs(self, tmp_path: Path):
        """Python language should include p/python, p/flask, p/django on top of base packs."""
        from src.scanners.semgrep import _BASE_CONFIGS, _build_configs
        python_configs = _build_configs("Python")
        base_configs = _build_configs(None)
        assert set(base_configs) == set(_BASE_CONFIGS)
        assert "p/python" in python_configs
        assert "p/flask" in python_configs
        assert len(python_configs) > len(base_configs)

    def test_unknown_language_uses_base_configs(self, tmp_path: Path):
        from src.scanners.semgrep import _BASE_CONFIGS, _build_configs
        configs = _build_configs("COBOL")
        assert configs == _BASE_CONFIGS

    def test_login_detected_uses_auto_config(self, tmp_path: Path):
        """When semgrep is logged in, --config auto should be used instead of packs."""
        from src.scanners.semgrep import _semgrep_logged_in
        with patch("src.scanners.semgrep._semgrep_logged_in", return_value=True):
            captured_cmd = []

            def capture(cmd, cwd):
                captured_cmd.extend(cmd)
                from unittest.mock import MagicMock
                r = MagicMock()
                r.returncode = 0
                r.stdout = '{"results":[],"errors":[]}'
                r.stderr = ""
                return r

            scanner = SemgrepScanner()
            scanner._execute = capture
            scanner._run(tmp_path)

        assert "--config" in captured_cmd
        auto_idx = captured_cmd.index("--config")
        assert captured_cmd[auto_idx + 1] == "auto"
        assert captured_cmd.count("--config") == 1  # only one --config auto, not multiple packs


class TestOSVScannerRc127:
    def test_rc127_returns_empty_with_info_log(self, tmp_path: Path):
        """rc=127 means no lockfiles found — should return empty, not crash."""
        with patch.object(OSVScanner, "_execute", return_value=_mock_run("", returncode=127)):
            findings = OSVScanner()._run(tmp_path)
        assert findings == []


class TestGitleaksScanner:
    def test_parses_secrets_with_git_dir_present(self, tmp_path: Path):
        # --no-git is always used regardless of whether .git exists
        (tmp_path / ".git").mkdir()
        output = json.dumps([{
            "RuleID": "aws-access-token",
            "Description": "AWS access key detected",
            "File": "config.py",
            "StartLine": 5,
        }])
        with patch.object(GitleaksScanner, "_execute", return_value=_mock_run(output, returncode=1)):
            findings = GitleaksScanner()._run(tmp_path)
        assert len(findings) == 1
        assert findings[0].severity == "CRITICAL"

    def test_no_git_flag_always_present(self, tmp_path: Path):
        """--no-git must always be present so the filesystem is scanned, not git history."""
        captured: list[str] = []

        def capture_cmd(cmd: list[str], cwd: Path):
            captured.extend(cmd)
            r = MagicMock()
            r.returncode = 0
            r.stdout = "[]"
            r.stderr = ""
            return r

        scanner = GitleaksScanner()
        scanner._execute = capture_cmd  # type: ignore[assignment]
        scanner._run(tmp_path)
        assert "--no-git" in captured

    def test_no_git_flag_present_even_when_dot_git_exists(self, tmp_path: Path):
        """Even with a .git folder present, --no-git ensures filesystem scan over git history."""
        (tmp_path / ".git").mkdir()
        captured: list[str] = []

        def capture_cmd(cmd: list[str], cwd: Path):
            captured.extend(cmd)
            r = MagicMock()
            r.returncode = 0
            r.stdout = "[]"
            r.stderr = ""
            return r

        scanner = GitleaksScanner()
        scanner._execute = capture_cmd  # type: ignore[assignment]
        scanner._run(tmp_path)
        assert "--no-git" in captured

    def test_parses_secrets_without_git(self, tmp_path: Path):
        output = json.dumps([{
            "RuleID": "generic-api-key",
            "Description": "API key found",
            "File": "app.py",
            "StartLine": 3,
        }])
        with patch.object(GitleaksScanner, "_execute", return_value=_mock_run(output, returncode=1)):
            findings = GitleaksScanner()._run(tmp_path)
        assert len(findings) == 1

    def test_error_exit_code_returns_empty(self, tmp_path: Path):
        with patch.object(GitleaksScanner, "_execute", return_value=_mock_run("", returncode=126)):
            findings = GitleaksScanner()._run(tmp_path)
        assert findings == []

    def test_no_secrets_returns_empty(self, tmp_path: Path):
        with patch.object(GitleaksScanner, "_execute", return_value=_mock_run("")):
            findings = GitleaksScanner()._run(tmp_path)
        assert findings == []


class TestOSVScanner:
    def test_parses_vulnerabilities(self, tmp_path: Path):
        output = json.dumps({
            "results": [{
                "source": {"path": "requirements.txt"},
                "packages": [{
                    "package": {"name": "flask", "version": "1.0.0"},
                    "vulnerabilities": [{
                        "id": "GHSA-1234-5678-abcd",
                        "summary": "Remote code execution in Flask",
                        "database_specific": {"severity": "HIGH"},
                    }],
                }],
            }]
        })
        with patch.object(OSVScanner, "_execute", return_value=_mock_run(output)):
            findings = OSVScanner()._run(tmp_path)
        assert len(findings) == 1
        assert findings[0].severity == "HIGH"
        assert "flask" in findings[0].title

    def test_empty_results(self, tmp_path: Path):
        with patch.object(OSVScanner, "_execute", return_value=_mock_run(json.dumps({"results": []}))):
            findings = OSVScanner()._run(tmp_path)
        assert findings == []
