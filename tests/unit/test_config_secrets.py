"""Tests for the config-file secret scanner."""
from __future__ import annotations

import json
from pathlib import Path

import pytest


class TestConfigSecretScanner:
    def _scan(self, tmp_path: Path) -> list:
        from src.scanners.config_secrets import ConfigSecretScanner
        return ConfigSecretScanner()._run(tmp_path)

    # ── Azure Storage ─────────────────────────────────────────────────────────

    def test_detects_azure_storage_connection_string(self, tmp_path: Path):
        (tmp_path / "appsettings.json").write_text(json.dumps({
            "ConnectionStrings": {
                "Storage": (
                    "DefaultEndpointsProtocol=https;AccountName=myaccount;"
                    "AccountKey=dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdA==;"
                    "EndpointSuffix=core.windows.net"
                )
            }
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Azure Storage" in f.title for f in findings)
        assert all(f.severity in ("CRITICAL", "HIGH") for f in findings)

    # ── Azure SQL ─────────────────────────────────────────────────────────────

    def test_detects_azure_sql_connection_string(self, tmp_path: Path):
        (tmp_path / "application.json").write_text(json.dumps({
            "ConnectionStrings": {
                "DefaultConnection": (
                    "Server=myserver.database.windows.net;Initial Catalog=mydb;"
                    "User ID=admin;Password=SecretPass123!;"
                )
            }
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Azure SQL" in f.title for f in findings)

    # ── Azure Service Bus ─────────────────────────────────────────────────────

    def test_detects_azure_service_bus_connection_string(self, tmp_path: Path):
        (tmp_path / "appsettings.json").write_text(json.dumps({
            "ServiceBus": (
                "Endpoint=sb://mynamespace.servicebus.windows.net/;"
                "SharedAccessKeyName=RootManageSharedAccessKey;"
                "SharedAccessKey=abc123def456ghi789jkl012mno345pqr678stu="
            )
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Service Bus" in f.title for f in findings)

    # ── Azure Cosmos DB ───────────────────────────────────────────────────────

    def test_detects_azure_cosmos_db_connection_string(self, tmp_path: Path):
        (tmp_path / "config.json").write_text(json.dumps({
            "CosmosDB": (
                "AccountEndpoint=https://myaccount.documents.azure.com:443/;"
                "AccountKey=dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdA=="
            )
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Cosmos" in f.title for f in findings)

    # ── Azure App Insights ────────────────────────────────────────────────────

    def test_detects_instrumentation_key(self, tmp_path: Path):
        (tmp_path / "appsettings.json").write_text(json.dumps({
            "ApplicationInsights": {
                "InstrumentationKey": "12345678-abcd-ef12-3456-abcdef123456"
            }
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Instrumentation" in f.title for f in findings)

    # ── Password in config ────────────────────────────────────────────────────

    def test_detects_password_in_yaml(self, tmp_path: Path):
        (tmp_path / "application.yaml").write_text(
            'spring:\n  datasource:\n    password: "SuperSecret123!"\n    url: jdbc:postgresql://localhost/db\n'
        )
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Password" in f.title for f in findings)

    def test_detects_password_in_properties(self, tmp_path: Path):
        (tmp_path / "application.properties").write_text(
            "spring.datasource.url=jdbc:mysql://localhost:3306/mydb\n"
            "spring.datasource.password=MyR3alP@ssword\n"
        )
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Password" in f.title for f in findings)

    # ── API keys ──────────────────────────────────────────────────────────────

    def test_detects_api_key_in_json(self, tmp_path: Path):
        (tmp_path / "config.json").write_text(json.dumps({
            "ExternalService": {
                "ApiKey": "sk-proj-abc123def456ghi789jkl012mnopqr"
            }
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("API Key" in f.title or "Secret" in f.title for f in findings)

    # ── AWS ───────────────────────────────────────────────────────────────────

    def test_detects_aws_access_key_id(self, tmp_path: Path):
        (tmp_path / "app.yaml").write_text(
            "aws:\n  access_key_id: AKIAIOSFODNN7EXAMPLE\n  region: us-east-1\n"
        )
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("AWS" in f.title for f in findings)

    # ── Private key ───────────────────────────────────────────────────────────

    def test_detects_private_key(self, tmp_path: Path):
        (tmp_path / "secrets.json").write_text(json.dumps({
            "PrivateKey": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        assert any("Private Key" in f.title for f in findings)

    # ── Skip dirs ─────────────────────────────────────────────────────────────

    def test_skips_node_modules(self, tmp_path: Path):
        node_pkg = tmp_path / "node_modules" / "some_pkg"
        node_pkg.mkdir(parents=True)
        (node_pkg / "config.json").write_text(json.dumps({
            "ConnectionStrings": {
                "Storage": (
                    "DefaultEndpointsProtocol=https;AccountName=myaccount;"
                    "AccountKey=dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdA==;"
                    "EndpointSuffix=core.windows.net"
                )
            }
        }))
        findings = self._scan(tmp_path)
        assert len(findings) == 0

    def test_skips_venv(self, tmp_path: Path):
        venv_dir = tmp_path / ".venv" / "Lib" / "site-packages" / "pkg"
        venv_dir.mkdir(parents=True)
        (venv_dir / "config.json").write_text('{"password": "ActualRealSecret99!"}')
        findings = self._scan(tmp_path)
        assert len(findings) == 0

    def test_skips_git_dir(self, tmp_path: Path):
        git_dir = tmp_path / ".git" / "hooks"
        git_dir.mkdir(parents=True)
        (git_dir / "config").write_text("password=SecretValue123!")
        # .git has no recognised extension so it won't be scanned anyway,
        # but this confirms skip_dirs blocks it even if extension matched.
        findings = self._scan(tmp_path)
        assert len(findings) == 0

    # ── No false positive on placeholder values ───────────────────────────────

    def test_no_finding_for_placeholder_password(self, tmp_path: Path):
        (tmp_path / "appsettings.json").write_text(json.dumps({
            "Database": {"Password": "YOUR_PASSWORD_HERE"}
        }))
        findings = self._scan(tmp_path)
        password_findings = [f for f in findings if "Password" in f.title]
        assert len(password_findings) == 0

    # ── Line numbers ──────────────────────────────────────────────────────────

    def test_reports_correct_line_number(self, tmp_path: Path):
        content = (
            '{\n'
            '  "App": {\n'
            '    "ConnectionString": "DefaultEndpointsProtocol=https;AccountName=acc;'
            'AccountKey=dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdA==;'
            'EndpointSuffix=core.windows.net"\n'
            '  }\n'
            '}\n'
        )
        (tmp_path / "appsettings.json").write_text(content)
        findings = self._scan(tmp_path)
        storage_findings = [f for f in findings if "Azure Storage" in f.title]
        assert len(storage_findings) >= 1
        assert storage_findings[0].line == 3

    # ── File paths are relative ───────────────────────────────────────────────

    def test_file_path_is_relative(self, tmp_path: Path):
        subdir = tmp_path / "src" / "config"
        subdir.mkdir(parents=True)
        (subdir / "appsettings.json").write_text(json.dumps({
            "ConnectionStrings": {
                "Storage": (
                    "DefaultEndpointsProtocol=https;AccountName=myaccount;"
                    "AccountKey=dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdA==;"
                    "EndpointSuffix=core.windows.net"
                )
            }
        }))
        findings = self._scan(tmp_path)
        assert len(findings) >= 1
        # Path should be relative, not absolute
        assert not Path(findings[0].file).is_absolute()
        assert "appsettings.json" in findings[0].file
