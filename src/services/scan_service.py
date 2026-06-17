from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from src.integrations.azure_devops import AzureDevOpsIntegration
from src.reporting.generator import ReportGenerator
from src.schemas.scan_result import ScanResult
from src.utils.logger import get_logger
from src.utils.repo_cleanup import RepoCleanup
from src.utils.tech_detector import TechDetector
from src.utils.tool_validator import ToolValidator

load_dotenv()
console = Console()


@dataclass
class ScanConfig:
    source: str
    repo_url: str
    branch: str
    ai_provider: str
    output_dir: Path = field(default_factory=lambda: Path("./reports"))
    local_path: Path | None = None  # if set: skip clone, scan in-place, skip cleanup
    debug: bool = False  # enables litellm._turn_on_debug() for verbose LLM request/response logging
    pat_override: str | None = None  # None = look up env/DB; "" = explicitly no auth (public repo)


class ScanService:
    def execute(self, config: ScanConfig) -> ScanResult:
        scan_id = str(uuid.uuid4())
        log = get_logger(__name__, scan_id)
        cleanup = RepoCleanup()
        temp_dir = (Path("temp") / f"scan_{scan_id[:8]}").resolve()
        scan_path: Path | None = None
        is_local = config.local_path is not None

        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
                transient=True,
            ) as progress:
                task = progress.add_task("Validating tools…", total=None)

                # 1. Validate scanner binaries
                ToolValidator().assert_all_present()

                if is_local:
                    # ── LOCAL SCAN ────────────────────────────────────────────
                    scan_path = config.local_path.resolve()
                    if not scan_path.exists():
                        raise RuntimeError(f"Local path does not exist: {scan_path}")
                    display_name = str(scan_path)
                    log.info("Local scan mode — scanning %s", scan_path)
                    progress.update(task, description=f"Scanning local directory: {scan_path.name}…")
                else:
                    # ── REMOTE SCAN ───────────────────────────────────────────
                    progress.update(task, description="Cloning repository…")
                    pat = self._get_pat(config.source, pat_override=config.pat_override)
                    temp_dir.mkdir(parents=True, exist_ok=True)
                    if config.source == "github":
                        from src.integrations.github import GitHubIntegration
                        scan_path = GitHubIntegration().clone(
                            repo_url=config.repo_url,
                            branch=config.branch,
                            token=pat,
                            target_dir=temp_dir,
                            scan_id=scan_id,
                        )
                    else:
                        scan_path = AzureDevOpsIntegration().clone(
                            repo_url=config.repo_url,
                            branch=config.branch,
                            pat=pat,
                            target_dir=temp_dir,
                            scan_id=scan_id,
                        )
                    display_name = config.repo_url

                progress.update(task, description="Detecting technology stack…")

                # 2. Detect tech stack
                tech_stack = TechDetector().detect(scan_path)
                log.info("Detected: %s", tech_stack.model_dump())

                # 3. Agent: run scanners + AI analysis
                progress.update(task, description="Agent scanning + analyzing (tool-calling)…")
                from src.analyzers.agent_runner import SecurityAgentRunner

                # Load NVD API key if configured
                nvd_api_key: str | None = None
                try:
                    from src.services.config_service import ConfigService as _CS
                    nvd_api_key = _CS().get_nvd_api_key()
                    if nvd_api_key:
                        log.info("NVD API key loaded — enriched CVE data enabled (50 req/30s)")
                    else:
                        log.info("No NVD API key — using anonymous NVD access (5 req/30s)")
                except Exception:
                    pass

                api_key, api_base, model_name = self._get_llm_credentials(config.ai_provider)
                enriched_findings, executive_summary = SecurityAgentRunner(
                    ai_provider=config.ai_provider,
                    model=model_name,
                    api_key=api_key,
                    api_base=api_base,
                    nvd_api_key=nvd_api_key,
                    debug=config.debug,
                ).run(repo_path=scan_path, tech_stack=tech_stack, scan_id=scan_id)
                log.info("Agent returned %d enriched findings", len(enriched_findings))
                progress.update(task, description="Generating PDF report…")

                # 4. Build result
                result = ScanResult(
                    scan_id=scan_id,
                    repo_url=display_name,
                    branch=config.branch or "local",
                    ai_provider=config.ai_provider,
                    tech_stack=tech_stack,
                    raw_findings=[],
                    enriched_findings=enriched_findings,
                    executive_summary=executive_summary,
                    scanners_used=["semgrep", "gitleaks", "osv-scanner", "config-secrets"],
                )

                # 5. Generate report
                report_path = ReportGenerator().generate(result, config.output_dir, scan_id)
                progress.update(task, description="Done!")

            self._print_summary(result, report_path)

            # 6. Save to history DB
            try:
                from src.services.history_service import HistoryService
                HistoryService().save_scan(result, report_path, status="completed")
                HistoryService().log_audit("scan_completed", "scan", scan_id, display_name)
            except Exception as hist_exc:
                log.warning("Could not save scan history: %s", hist_exc)

            return result

        finally:
            # Clean up temp dir only for remote scans — never delete the user's local code
            if not is_local:
                if scan_path and scan_path != config.local_path:
                    cleanup.destroy(scan_path)
                if temp_dir.exists():
                    cleanup.destroy(temp_dir)

    def _get_pat(self, source: str, pat_override: str | None = None) -> str:
        if pat_override is not None:  # explicit "" means "no auth" (public repo)
            return pat_override

        env_key = {
            "azure-devops": "AZURE_PAT",
            "github": "GITHUB_TOKEN",
            "gitlab": "GITLAB_TOKEN",
        }.get(source.lower(), "AZURE_PAT")

        pat = os.environ.get(env_key, "")
        if pat:
            return pat

        # Fall back to DB config
        try:
            from src.services.config_service import ConfigService
            sc = ConfigService().get_default_source_control(platform=source)
            if sc:
                return ConfigService().get_pat(sc)
        except Exception:
            pass

        raise RuntimeError(
            f"No credentials found for '{source}'. "
            f"Run 'zero-strike config azure' to save credentials, "
            f"or set the {env_key} environment variable."
        )

    def _get_llm_credentials(self, provider: str) -> tuple[str | None, str | None, str | None]:
        """Return (api_key, api_base, model_name) for the given provider.

        Priority: DB lookup by name → environment variables → None (litellm uses its own env lookup).
        model_name is None when not saved — SecurityAgentRunner will fall back to its default map.
        """
        _env_key_map = {
            "anthropic": "ANTHROPIC_API_KEY",
            "openai": "OPENAI_API_KEY",
            "lmstudio": "LM_STUDIO_API_KEY",
            "kimi": "KIMI_API_KEY",
            # NVIDIA_API_KEY is the official env var name; NVIDIA_NIM_API_KEY kept as alias
            "nvidia-nim": ["NVIDIA_API_KEY", "NVIDIA_NIM_API_KEY"],
        }
        _env_base_map = {
            "lmstudio": "LM_STUDIO_BASE_URL",
            "nvidia-nim": "NVIDIA_NIM_BASE_URL",
        }

        api_key: str | None = None
        api_base: str | None = None
        model_name: str | None = None

        # 1. Look up DB by provider name (works regardless of which is set as default)
        try:
            from src.services.config_service import ConfigService
            svc = ConfigService()
            llm = svc.get_llm_provider_by_name(provider)
            if llm:
                api_key = svc.get_llm_api_key(llm)
                api_base = svc.get_llm_base_url(llm)
                model_name = llm.model_name
        except Exception:
            pass

        # 2. Fall back to environment variables
        if not api_key:
            env_keys = _env_key_map.get(provider.lower(), provider.upper().replace("-", "_") + "_API_KEY")
            if isinstance(env_keys, list):
                for k in env_keys:
                    api_key = os.environ.get(k) or None
                    if api_key:
                        break
            else:
                api_key = os.environ.get(env_keys) or None
        if not api_base:
            api_base = os.environ.get(_env_base_map.get(provider.lower(), "")) or None

        # 3. LM Studio default: any non-empty key is fine
        if provider.lower() == "lmstudio" and not api_key:
            api_key = "lm-studio"

        return api_key, api_base, model_name

    def _print_summary(self, result: ScanResult, report_path: Path) -> None:
        console.print("\n[bold green]Scan complete![/bold green]")
        console.print(f"  Critical : [red]{result.critical_count}[/red]")
        console.print(f"  High     : [orange3]{result.high_count}[/orange3]")
        console.print(f"  Medium   : [yellow]{result.medium_count}[/yellow]")
        console.print(f"  Low      : [cyan]{result.low_count}[/cyan]")
        console.print(f"\n[bold]Report:[/bold] {report_path}")
