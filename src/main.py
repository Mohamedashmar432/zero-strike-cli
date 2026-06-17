from __future__ import annotations

import io
import os
import sys
from typing import Optional

# Force UTF-8 output on Windows so Unicode symbols render correctly
if sys.platform == "win32" and hasattr(sys.stdout, "buffer"):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import typer
from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

app = typer.Typer(
    name="zero-strike",
    help="Windows-first AI-powered SAST security scanner.",
    no_args_is_help=True,
)
config_app = typer.Typer(help="Configure Zero-Strike settings (providers, credentials, preferences).")
app.add_typer(config_app, name="config")

console = Console()


# ─── SCAN ─────────────────────────────────────────────────────────────────────


@app.command()
def scan(
    source: Optional[str] = typer.Option(None, "--source", help="VCS provider (azure-devops, github)"),
    repo_url: Optional[str] = typer.Option(None, "--repo-url", help="Remote repository URL (omit for interactive mode)"),
    branch: Optional[str] = typer.Option(None, "--branch", help="Branch to scan"),
    ai_provider: Optional[str] = typer.Option(None, "--ai-provider", help="AI provider override"),
    output: str = typer.Option("./reports", "--output", help="Output directory for reports"),
    local: Optional[str] = typer.Option(None, "--local", help="Scan a local directory directly — no clone needed"),
    debug: bool = typer.Option(False, "--debug", help="Enable litellm debug logging to see exact LLM requests and errors"),
) -> None:
    """Scan a repository for security vulnerabilities and generate a PDF report.

    Three modes:

    \b
    Local:       zero-strike scan --local C:\\path\\to\\project
    Direct URL:  zero-strike scan --repo-url https://dev.azure.com/org/proj/_git/repo
    Interactive: zero-strike scan   (picks repo/branch from saved config)
    """
    from pathlib import Path
    from src.services.scan_service import ScanConfig, ScanService

    _provider = ai_provider or _load_default_ai_provider()

    if local:
        # ── Local directory scan ──────────────────────────────────────────
        local_path = Path(local).resolve()
        if not local_path.exists():
            console.print(f"[red]Path not found: {local_path}[/red]")
            raise typer.Exit(1)
        if not local_path.is_dir():
            console.print(f"[red]Not a directory: {local_path}[/red]")
            raise typer.Exit(1)
        console.print(f"\nScanning local directory: [bold]{local_path}[/bold]\n")
        config = ScanConfig(
            source="local",
            repo_url=str(local_path),
            branch="local",
            ai_provider=_provider,
            output_dir=Path(output),
            local_path=local_path,
            debug=debug,
        )
    elif repo_url:
        # ── Remote URL (direct / CI mode) ────────────────────────────────
        config = ScanConfig(
            source=source,
            repo_url=repo_url,
            branch=branch or "main",
            ai_provider=_provider,
            output_dir=Path(output),
            debug=debug,
        )
    else:
        # ── Interactive: pick platform then repo/branch ───────────────────
        resolved_source = source or _pick_platform()
        config = _interactive_scan_config(resolved_source, branch, ai_provider, output, debug)

    ScanService().execute(config)


def _load_default_ai_provider() -> str:
    try:
        from src.services.config_service import ConfigService
        provider = ConfigService().get_default_llm_provider()
        if provider:
            return provider.provider_name
    except Exception:
        pass
    return "anthropic"


def _pick_platform() -> str:
    console.print("\n[bold]Select Source Control Platform[/bold]\n")
    console.print("  1. Azure DevOps")
    console.print("  2. GitHub\n")
    choice = Prompt.ask("Platform", default="1").strip()
    return "github" if choice == "2" else "azure-devops"


def _interactive_scan_config(
    source: str,
    branch_override: str | None,
    ai_provider_override: str | None,
    output: str,
    debug: bool = False,
):
    if source == "github":
        return _interactive_github_scan_config(branch_override, ai_provider_override, output, debug)
    return _interactive_azdo_scan_config(source, branch_override, ai_provider_override, output, debug)


def _interactive_azdo_scan_config(
    source: str,
    branch_override: str | None,
    ai_provider_override: str | None,
    output: str,
    debug: bool = False,
):
    from pathlib import Path
    from src.integrations.azure_devops import AzureDevOpsIntegration
    from src.services.config_service import ConfigService
    from src.services.scan_service import ScanConfig

    cfg_svc = ConfigService()

    all_azure = [sc for sc in cfg_svc.list_source_controls() if sc.platform == "azure-devops"]
    if not all_azure:
        console.print("[red]No saved Azure DevOps credentials.[/red]")
        console.print("Run: [bold]zero-strike config azure[/bold]")
        raise typer.Exit(1)

    if len(all_azure) == 1:
        sc = all_azure[0]
    else:
        console.print("\n[bold]Saved Azure DevOps Configs:[/bold]")
        for i, c in enumerate(all_azure, 1):
            tag = " [green](default)[/green]" if c.is_default else ""
            console.print(f"  {i}. {c.organization} / {c.project}{tag}")
        choice = Prompt.ask("Select config", default="1")
        try:
            sc = all_azure[int(choice) - 1]
        except (IndexError, ValueError):
            console.print("[red]Invalid selection.[/red]")
            raise typer.Exit(1)

    pat = cfg_svc.get_pat(sc)
    azdo = AzureDevOpsIntegration()

    console.print(f"\n[bold]Fetching repositories from {sc.organization}/{sc.project}…[/bold]")
    try:
        repos = azdo.list_repositories(sc.organization, sc.project, pat)
    except Exception as exc:
        console.print(f"[red]Failed to list repositories: {exc}[/red]")
        raise typer.Exit(1)

    if not repos:
        console.print("[red]No repositories found.[/red]")
        raise typer.Exit(1)

    console.print("\n[bold]Available Repositories:[/bold]")
    for i, repo in enumerate(repos, 1):
        console.print(f"  {i}. {repo['name']}")

    choice = Prompt.ask("Select repository", default="1")
    try:
        selected_repo = repos[int(choice) - 1]
    except (IndexError, ValueError):
        console.print("[red]Invalid selection.[/red]")
        raise typer.Exit(1)

    try:
        branches = azdo.list_branches(sc.organization, sc.project, selected_repo["id"], pat)
    except Exception:
        branches = ["main"]

    console.print(f"\n[bold]Available Branches:[/bold]")
    for i, b in enumerate(branches, 1):
        console.print(f"  {i}. {b}")

    default_branch = cfg_svc.get_preference("default_branch", "main")
    branch_choice = Prompt.ask("Select branch", default=default_branch)

    if branch_choice.isdigit():
        try:
            selected_branch = branches[int(branch_choice) - 1]
        except IndexError:
            selected_branch = branch_choice
    else:
        selected_branch = branch_choice

    if ai_provider_override:
        ai_provider = ai_provider_override
    else:
        llm = cfg_svc.get_default_llm_provider()
        if not llm:
            console.print("[red]No AI provider configured.[/red]")
            console.print("Run: [bold]zero-strike config llm[/bold]")
            raise typer.Exit(1)
        ai_provider = llm.provider_name

    repo_url = selected_repo.get("remoteUrl", "")
    console.print(f"\n[dim]Scanning [bold]{selected_repo['name']}[/bold] @ {selected_branch} with {ai_provider}[/dim]\n")

    return ScanConfig(
        source=source,
        repo_url=repo_url,
        branch=selected_branch,
        ai_provider=ai_provider,
        output_dir=Path(output),
        debug=debug,
    )


def _interactive_github_scan_config(
    branch_override: str | None,
    ai_provider_override: str | None,
    output: str,
    debug: bool = False,
):
    from pathlib import Path
    from src.integrations.github import GitHubIntegration
    from src.services.config_service import ConfigService
    from src.services.scan_service import ScanConfig

    cfg_svc = ConfigService()
    gh = GitHubIntegration()

    saved_gh = [sc for sc in cfg_svc.list_source_controls() if sc.platform == "github"]

    repo_url: str = ""
    token: str = ""

    if saved_gh:
        console.print("\n[bold]GitHub[/bold]\n")
        console.print("  1. Use saved credentials (browse repos)")
        console.print("  2. Enter URL manually\n")
        mode = Prompt.ask("Mode", default="1").strip()
    else:
        mode = "2"

    if mode == "1" and saved_gh:
        if len(saved_gh) == 1:
            sc = saved_gh[0]
        else:
            console.print("\n[bold]Saved GitHub Configs:[/bold]")
            for i, c in enumerate(saved_gh, 1):
                tag = " [green](default)[/green]" if c.is_default else ""
                console.print(f"  {i}. {c.organization}{tag}")
            choice = Prompt.ask("Select config", default="1")
            try:
                sc = saved_gh[int(choice) - 1]
            except (IndexError, ValueError):
                console.print("[red]Invalid selection.[/red]")
                raise typer.Exit(1)

        token = cfg_svc.get_pat(sc)
        owner = sc.organization

        console.print(f"\n[bold]Fetching repositories for {owner}…[/bold]")
        try:
            repos = gh.list_repositories(owner, token)
        except Exception as exc:
            console.print(f"[red]Failed to list repositories: {exc}[/red]")
            raise typer.Exit(1)

        if not repos:
            console.print("[red]No repositories found.[/red]")
            raise typer.Exit(1)

        console.print(f"\n[bold]Available Repositories ({owner}):[/bold]")
        for i, r in enumerate(repos, 1):
            console.print(f"  {i}. {r['name']}")

        repo_choice = Prompt.ask("Select repository", default="1")
        try:
            selected_repo = repos[int(repo_choice) - 1]
        except (IndexError, ValueError):
            console.print("[red]Invalid selection.[/red]")
            raise typer.Exit(1)

        repo_url = selected_repo["clone_url"]
        repo_name = selected_repo["name"]

        try:
            branches = gh.list_branches(owner, repo_name, token)
        except Exception:
            branches = ["main"]
    else:
        # Manual URL entry
        repo_url = Prompt.ask("Repository URL (e.g. https://github.com/owner/repo)").strip()
        if not repo_url:
            console.print("[red]Repository URL is required.[/red]")
            raise typer.Exit(1)

        token = Prompt.ask(
            "Personal Access Token (press Enter to skip for public repos)",
            default="",
            password=True,
        ).strip()

        # Parse owner/repo from URL for branch listing
        parts = repo_url.rstrip("/").replace(".git", "").split("/")
        owner_part = parts[-2] if len(parts) >= 2 else ""
        repo_name_part = parts[-1] if parts else ""

        try:
            branches = gh.list_branches(owner_part, repo_name_part, token)
        except Exception:
            branches = ["main"]

    console.print(f"\n[bold]Available Branches:[/bold]")
    for i, b in enumerate(branches, 1):
        console.print(f"  {i}. {b}")

    default_branch = cfg_svc.get_preference("default_branch", "main")
    branch_input = branch_override or Prompt.ask("Select branch", default=default_branch)

    if branch_input.isdigit():
        try:
            selected_branch = branches[int(branch_input) - 1]
        except IndexError:
            selected_branch = branch_input
    else:
        selected_branch = branch_input

    if ai_provider_override:
        ai_provider = ai_provider_override
    else:
        llm = cfg_svc.get_default_llm_provider()
        if not llm:
            console.print("[red]No AI provider configured.[/red]")
            console.print("Run: [bold]zero-strike config llm[/bold]")
            raise typer.Exit(1)
        ai_provider = llm.provider_name

    console.print(f"\n[dim]Scanning [bold]{repo_url}[/bold] @ {selected_branch} with {ai_provider}[/dim]\n")

    return ScanConfig(
        source="github",
        repo_url=repo_url,
        branch=selected_branch,
        ai_provider=ai_provider,
        output_dir=Path(output),
        pat_override=token if token else "",
        debug=debug,
    )


# ─── HISTORY ──────────────────────────────────────────────────────────────────


@app.command()
def history(
    limit: int = typer.Option(20, "--limit", help="Number of recent scans to show"),
) -> None:
    """Show recent scan history."""
    from src.services.history_service import HistoryService

    scans = HistoryService().list_scans(limit=limit)
    if not scans:
        console.print("[yellow]No scan history found.[/yellow]")
        console.print("Run [bold]zero-strike scan[/bold] to create your first scan.")
        return

    _SCORE_LABEL = {4: "[red]CRITICAL[/red]", 3: "[orange3]HIGH[/orange3]", 2: "[yellow]MEDIUM[/yellow]", 1: "[cyan]LOW[/cyan]", 0: "[dim]INFO[/dim]"}

    table = Table(title="Scan History", show_header=True, header_style="bold")
    table.add_column("#", style="dim", width=4)
    table.add_column("Date", width=19)
    table.add_column("Repository")
    table.add_column("Branch", width=16)
    table.add_column("Risk", width=10)
    table.add_column("Status", width=10)
    table.add_column("Report")

    for i, s in enumerate(scans, 1):
        risk_label = _SCORE_LABEL.get(s.risk_score or 0, "[dim]—[/dim]")
        status_color = "green" if s.status == "completed" else "red"
        table.add_row(
            str(i),
            s.scan_date.strftime("%Y-%m-%d %H:%M"),
            s.repository.split("/")[-1] if "/" in s.repository else s.repository,
            s.branch,
            risk_label,
            f"[{status_color}]{s.status}[/{status_color}]",
            s.report_path or "—",
        )

    console.print(table)


# ─── CONFIG ───────────────────────────────────────────────────────────────────


@config_app.callback(invoke_without_command=True)
def config_menu(ctx: typer.Context) -> None:
    """Interactive configuration menu."""
    if ctx.invoked_subcommand:
        return
    console.print("\n[bold]Zero-Strike Configuration[/bold]\n")
    console.print("  configure  → [dim]zero-strike config llm[/dim]          Add LLM provider")
    console.print("  configure  → [dim]zero-strike config azure[/dim]        Add Azure DevOps")
    console.print("  configure  → [dim]zero-strike config github[/dim]       Add GitHub")
    console.print("  configure  → [dim]zero-strike config nvd[/dim]          Configure NVD API key")
    console.print("  view       → [dim]zero-strike config show[/dim]         View all config")
    console.print("  test       → [dim]zero-strike config test[/dim]         Test connections")
    console.print("  switch     → [dim]zero-strike config use-llm[/dim]        Switch default LLM provider")
    console.print("  switch     → [dim]zero-strike config use-azure[/dim]      Switch default Azure config")
    console.print("  switch     → [dim]zero-strike config use-github[/dim]     Switch default GitHub config")
    console.print("  remove     → [dim]zero-strike config remove-llm[/dim]    Remove an LLM entry")
    console.print("  remove     → [dim]zero-strike config remove-azure[/dim]   Remove an Azure entry")
    console.print("  remove     → [dim]zero-strike config remove-github[/dim]  Remove a GitHub entry")
    console.print()


@config_app.command("llm")
def config_llm() -> None:
    """Configure an LLM provider (API key, model, base URL)."""
    from src.services.config_service import ConfigService

    # Providers that need a base URL (OpenAI-compatible local/remote endpoints)
    # nvidia-nim is excluded: litellm's nvidia_nim/ prefix sets the URL automatically
    _NEEDS_BASE_URL = {"lmstudio", "custom"}

    _PROVIDERS = [
        ("anthropic",  "claude-sonnet-4-6",                   None),
        ("openai",     "gpt-4o",                               None),
        ("lmstudio",   "llama-3.2-3b-instruct",                "http://localhost:1234/v1"),
        ("kimi",       "moonshot-v1-32k",                      None),
        ("nvidia-nim", "meta/llama-3.1-70b-instruct",          None),
        ("custom",     "",                                     ""),
    ]

    console.print("\n[bold]Configure LLM Provider[/bold]\n")
    console.print("  1. Anthropic          (Claude — cloud)")
    console.print("  2. OpenAI             (GPT — cloud)")
    console.print("  3. LM Studio          (local — OpenAI-compatible)")
    console.print("  4. Kimi / Moonshot    (cloud)")
    console.print("  5. NVIDIA NIM         (cloud / self-hosted)")
    console.print("  6. Custom             (any OpenAI-compatible endpoint)\n")

    choice = Prompt.ask("Select provider", default="1")
    try:
        provider_name, default_model, default_base_url = _PROVIDERS[int(choice) - 1]
    except (IndexError, ValueError):
        console.print("[red]Invalid choice.[/red]")
        raise typer.Exit(1)

    # Custom: let user set their own provider name
    if provider_name == "custom":
        provider_name = Prompt.ask("Provider name (e.g. deepseek, together-ai, mistral)").strip().lower()
        if not provider_name:
            console.print("[red]Provider name cannot be empty.[/red]")
            raise typer.Exit(1)

    # Model name
    model = Prompt.ask("Model name", default=default_model).strip()
    if not model:
        console.print("[red]Model name cannot be empty.[/red]")
        raise typer.Exit(1)

    # Base URL — required for local/custom, optional otherwise
    base_url: str | None = None
    needs_url = provider_name in _NEEDS_BASE_URL or default_base_url is not None
    if needs_url:
        entered = Prompt.ask("Base URL", default=default_base_url or "").strip()
        base_url = entered or None
        if provider_name in _NEEDS_BASE_URL and not base_url:
            console.print("[red]Base URL is required for this provider.[/red]")
            raise typer.Exit(1)

    # API Key — optional for LM Studio (any value works), required for all others
    if provider_name == "lmstudio":
        api_key = Prompt.ask("API Key (press Enter for default 'lm-studio')", default="lm-studio", password=False).strip() or "lm-studio"
    else:
        api_key = Prompt.ask(f"API Key for {provider_name}", password=True).strip()
        if not api_key:
            console.print("[red]API key cannot be empty.[/red]")
            raise typer.Exit(1)

    # Apply litellm routing prefix based on provider
    if provider_name == "nvidia-nim":
        # Use litellm's native nvidia_nim/ prefix — no api_base needed, only api_key
        if not model.startswith(("nvidia_nim/", "openai/")):
            model = f"nvidia_nim/{model}"
            console.print(f"[dim]Model stored as: {model} (NVIDIA NIM native routing)[/dim]")
    elif provider_name in {"lmstudio", "kimi", "custom"}:
        if not model.startswith(("openai/", "anthropic/", "azure/")):
            model = f"openai/{model}"
            console.print(f"[dim]Model stored as: {model} (OpenAI-compatible routing)[/dim]")

    is_default = Confirm.ask("Set as default provider?", default=True)

    ConfigService().add_llm_provider(
        provider_name=provider_name,
        api_key=api_key,
        model_name=model,
        base_url=base_url,
        is_default=is_default,
    )
    console.print(f"\n[green]SAVED: {provider_name} configured.[/green]")
    if base_url:
        console.print(f"  Base URL : {base_url}")
    console.print(f"  Model    : {model}")


@config_app.command("azure")
def config_azure() -> None:
    """Configure Azure DevOps credentials."""
    from src.integrations.azure_devops import AzureDevOpsIntegration
    from src.services.config_service import ConfigService

    console.print("\n[bold]Configure Azure DevOps[/bold]\n")
    org = Prompt.ask("Organization (e.g. mycompany)")
    project = Prompt.ask("Project (e.g. myproject)")
    pat = Prompt.ask("Personal Access Token", password=True)

    if not all([org.strip(), project.strip(), pat.strip()]):
        console.print("[red]All fields are required.[/red]")
        raise typer.Exit(1)

    console.print("\n[dim]Testing connection…[/dim]")
    try:
        repos = AzureDevOpsIntegration().list_repositories(org, project, pat)
        console.print(f"[green]Connected. Found {len(repos)} repositories.[/green]")
    except Exception as exc:
        console.print(f"[red]Connection failed: {exc}[/red]")
        if not Confirm.ask("Save credentials anyway?", default=False):
            raise typer.Exit(1)

    is_default = Confirm.ask("Set as default Azure DevOps config?", default=True)
    ConfigService().add_source_control(
        platform="azure-devops",
        organization=org,
        project=project,
        pat_token=pat,
        is_default=is_default,
    )
    console.print(f"\n[green]Azure DevOps credentials saved (encrypted).[/green]")


@config_app.command("github")
def config_github() -> None:
    """Configure GitHub credentials (owner/org + PAT for private repos and repo listing)."""
    from src.integrations.github import GitHubIntegration
    from src.services.config_service import ConfigService

    console.print("\n[bold]Configure GitHub[/bold]\n")
    owner = Prompt.ask("GitHub username or organization (e.g. mycompany)").strip()
    if not owner:
        console.print("[red]Owner/organization is required.[/red]")
        raise typer.Exit(1)

    pat = Prompt.ask("Personal Access Token (repo scope)", password=True).strip()
    if not pat:
        console.print("[red]Personal Access Token is required.[/red]")
        raise typer.Exit(1)

    console.print("\n[dim]Testing connection…[/dim]")
    try:
        repos = GitHubIntegration().list_repositories(owner, pat)
        console.print(f"[green]Connected. Found {len(repos)} repositories.[/green]")
    except Exception as exc:
        console.print(f"[red]Connection failed: {exc}[/red]")
        if not Confirm.ask("Save credentials anyway?", default=False):
            raise typer.Exit(1)

    is_default = Confirm.ask("Set as default GitHub config?", default=True)
    ConfigService().add_source_control(
        platform="github",
        organization=owner,
        project="",
        pat_token=pat,
        is_default=is_default,
    )
    console.print(f"\n[green]GitHub credentials saved (encrypted).[/green]")


@config_app.command("nvd")
def config_nvd() -> None:
    """Configure NVD (National Vulnerability Database) API key for enriched CVE data."""
    import requests as _requests
    from src.services.config_service import ConfigService

    console.print("\n[bold]Configure NVD API Key[/bold]")
    console.print("[dim]Get a free API key at https://nvd.nist.gov/developers/request-an-api-key[/dim]")
    console.print("[dim]Without a key: 5 req/30s  |  With a key: 50 req/30s[/dim]\n")

    api_key = Prompt.ask("NVD API Key", password=True).strip()
    if not api_key:
        console.print("[red]API key cannot be empty.[/red]")
        raise typer.Exit(1)

    console.print("\n[dim]Testing NVD connection…[/dim]")
    try:
        resp = _requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": "CVE-2021-44228"},
            headers={"apiKey": api_key, "Accept": "application/json"},
            timeout=15,
        )
        if resp.status_code == 403:
            console.print("[red]NVD rejected the API key (403 Forbidden). Check key and try again.[/red]")
            raise typer.Exit(1)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        if vulns:
            console.print("[green]Connection successful — NVD API key is valid.[/green]")
        else:
            console.print("[yellow]Connected but test CVE not found — key may still be valid.[/yellow]")
    except _requests.Timeout:
        console.print("[yellow]NVD API timed out. Saving key anyway — NVD may be temporarily slow.[/yellow]")
    except _requests.RequestException as exc:
        console.print(f"[red]Connection failed: {exc}[/red]")
        if not Confirm.ask("Save key anyway?", default=False):
            raise typer.Exit(1)

    ConfigService().set_nvd_api_key(api_key)
    console.print("[green]NVD API key saved (encrypted).[/green]")


def _pick_default_llm(svc: "ConfigService") -> None:
    providers = svc.list_llm_providers()
    if not providers:
        console.print("[yellow]No LLM providers configured.[/yellow]")
        return

    console.print("\n[bold]Saved LLM Providers[/bold]\n")
    for i, p in enumerate(providers, 1):
        base = svc.get_llm_base_url(p)
        suffix = f" @ {base}" if base else ""
        tag = " [green](current default)[/green]" if p.is_default else ""
        console.print(f"  {i}. {p.provider_name} / {p.model_name}{suffix}{tag}")

    choice = Prompt.ask("\nSelect new default [Enter to cancel]", default="").strip()
    if not choice:
        console.print("Cancelled.")
        return

    try:
        target = providers[int(choice) - 1]
    except (ValueError, IndexError):
        console.print("[red]Invalid selection.[/red]")
        return

    svc.set_default_llm_provider(target.id)
    console.print(f"[green]Default LLM provider switched to: {target.provider_name} / {target.model_name}[/green]")


def _pick_default_azure(svc: "ConfigService") -> None:
    _pick_default_source_control(svc, platform="azure-devops")


def _pick_default_github(svc: "ConfigService") -> None:
    _pick_default_source_control(svc, platform="github")


def _pick_default_source_control(svc: "ConfigService", platform: str) -> None:
    label = "Azure DevOps" if platform == "azure-devops" else "GitHub"
    configs = [sc for sc in svc.list_source_controls() if sc.platform == platform]
    if not configs:
        console.print(f"[yellow]No {label} configs saved.[/yellow]")
        return

    console.print(f"\n[bold]Saved {label} Configs[/bold]\n")
    for i, sc in enumerate(configs, 1):
        tag = " [green](current default)[/green]" if sc.is_default else ""
        project_part = f" / {sc.project}" if sc.project else ""
        console.print(f"  {i}. {sc.organization}{project_part}{tag}")

    choice = Prompt.ask("\nSelect new default [Enter to cancel]", default="").strip()
    if not choice:
        console.print("Cancelled.")
        return

    try:
        target = configs[int(choice) - 1]
    except (ValueError, IndexError):
        console.print("[red]Invalid selection.[/red]")
        return

    svc.set_default_source_control(target.id)
    project_part = f" / {target.project}" if target.project else ""
    console.print(f"[green]Default {label} config switched to: {target.organization}{project_part}[/green]")


@config_app.command("show")
def config_show() -> None:
    """Display current configuration (secrets masked)."""
    from src.services.config_service import ConfigService

    svc = ConfigService()

    # LLM Providers
    providers = svc.list_llm_providers()
    table = Table(title="LLM Providers", show_header=True, header_style="bold")
    table.add_column("Provider")
    table.add_column("Model")
    table.add_column("API Key")
    table.add_column("Default")

    for p in providers:
        raw_key = svc.get_llm_api_key(p)
        masked = f"{'*' * (len(raw_key) - 4)}{raw_key[-4:]}" if len(raw_key) > 4 else "****"
        table.add_row(
            p.provider_name,
            p.model_name,
            masked,
            "[green]default[/green]" if p.is_default else "",
        )
    console.print(table)

    # Source Control
    sc_configs = svc.list_source_controls()
    sc_table = Table(title="Source Control", show_header=True, header_style="bold")
    sc_table.add_column("Platform")
    sc_table.add_column("Organization")
    sc_table.add_column("Project")
    sc_table.add_column("PAT")
    sc_table.add_column("Default")

    for sc in sc_configs:
        pat = svc.get_pat(sc)
        masked_pat = f"{'*' * max(0, len(pat) - 4)}{pat[-4:]}" if len(pat) > 4 else "****"
        sc_table.add_row(
            sc.platform, sc.organization,
            sc.project if sc.project else "[dim]—[/dim]",
            masked_pat,
            "[green]default[/green]" if sc.is_default else "",
        )
    console.print(sc_table)

    # NVD Configuration
    nvd_key = svc.get_nvd_api_key()
    if nvd_key:
        masked_nvd = f"{'*' * (len(nvd_key) - 4)}{nvd_key[-4:]}" if len(nvd_key) > 4 else "****"
        console.print(f"\n[bold]NVD API Key:[/bold] {masked_nvd} [green](configured)[/green]")
    else:
        console.print("\n[bold]NVD API Key:[/bold] [yellow]not configured (anonymous rate limit: 5 req/30s)[/yellow]")

    console.print()
    action = Prompt.ask(
        "[dim]Switch default?  [l] LLM   [a] Azure DevOps   [g] GitHub   [Enter] done[/dim]",
        default="",
    ).strip().lower()
    if action == "l":
        _pick_default_llm(svc)
    elif action == "a":
        _pick_default_azure(svc)
    elif action == "g":
        _pick_default_github(svc)


@config_app.command("test")
def config_test() -> None:
    """Test all saved connections — LLM providers and source control."""
    from src.integrations.azure_devops import AzureDevOpsIntegration
    from src.integrations.github import GitHubIntegration
    from src.services.config_service import ConfigService

    svc = ConfigService()
    all_ok = True

    # ── Test LLM providers ───────────────────────────────────────────────────
    providers = svc.list_llm_providers()
    if not providers:
        console.print("[yellow]No LLM providers configured. Run: zero-strike config llm[/yellow]")
    else:
        console.print("\n[bold]LLM Providers[/bold]")
        for p in providers:
            api_key = svc.get_llm_api_key(p)
            api_base = svc.get_llm_base_url(p)
            label = f"{p.provider_name} / {p.model_name}"
            if api_base:
                label += f" @ {api_base}"
            try:
                import litellm
                kwargs: dict = {
                    "model": p.model_name,
                    "messages": [{"role": "user", "content": "Reply with exactly one word: OK"}],
                    "max_tokens": 10,
                    "temperature": 0,
                }
                if api_key:
                    kwargs["api_key"] = api_key
                if api_base:
                    kwargs["api_base"] = api_base

                response = litellm.completion(**kwargs)
                reply = (response.choices[0].message.content or "").strip()
                console.print(f"  [green][PASS][/green] {label}")
                console.print(f"     Response: [dim]{reply[:80]}[/dim]")
            except Exception as exc:
                console.print(f"  [red][FAIL][/red] {label}")
                console.print(f"     Error: [red]{str(exc)[:200]}[/red]")
                all_ok = False

    # ── Test Source Control ──────────────────────────────────────────────────
    sc_configs = svc.list_source_controls()
    if not sc_configs:
        console.print("\n[yellow]No source control configured. Run: zero-strike config azure[/yellow]")
    else:
        console.print("\n[bold]Source Control[/bold]")
        for sc in sc_configs:
            pat = svc.get_pat(sc)
            project_part = f"/{sc.project}" if sc.project else ""
            label = f"{sc.platform} ({sc.organization}{project_part})"
            try:
                if sc.platform == "github":
                    repos = GitHubIntegration().list_repositories(sc.organization, pat)
                else:
                    repos = AzureDevOpsIntegration().list_repositories(sc.organization, sc.project, pat)
                console.print(f"  [green][PASS][/green] {label} — {len(repos)} repos accessible")
            except Exception as exc:
                console.print(f"  [red][FAIL][/red] {label} — {exc}")
                all_ok = False

    console.print()
    if all_ok:
        console.print("[bold green]All connections OK.[/bold green]")
    else:
        console.print("[bold yellow]Some connections failed. Check errors above.[/bold yellow]")


@config_app.command("remove-llm")
def config_remove_llm() -> None:
    """Remove a saved LLM provider entry."""
    from src.services.config_service import ConfigService

    svc = ConfigService()
    providers = svc.list_llm_providers()
    if not providers:
        console.print("[yellow]No LLM providers configured.[/yellow]")
        return

    console.print("\n[bold]Saved LLM Providers[/bold]\n")
    for i, p in enumerate(providers, 1):
        base = svc.get_llm_base_url(p)
        suffix = f" @ {base}" if base else ""
        tag = " [green](default)[/green]" if p.is_default else ""
        console.print(f"  {i}. {p.provider_name} / {p.model_name}{suffix}{tag}")

    choice = Prompt.ask("\nEnter number to delete (or Enter to cancel)", default="")
    if not choice.strip():
        console.print("Cancelled.")
        return

    try:
        idx = int(choice) - 1
        target = providers[idx]
    except (ValueError, IndexError):
        console.print("[red]Invalid selection.[/red]")
        return

    from rich.prompt import Confirm
    base = svc.get_llm_base_url(target)
    suffix = f" @ {base}" if base else ""
    if Confirm.ask(f"Delete '{target.provider_name} / {target.model_name}{suffix}'?", default=False):
        svc.delete_llm_provider(target.id)
        console.print("[green]Deleted.[/green]")
    else:
        console.print("Cancelled.")


@config_app.command("remove-azure")
def config_remove_azure() -> None:
    """Remove a saved Azure DevOps configuration entry."""
    from src.services.config_service import ConfigService

    svc = ConfigService()
    configs = svc.list_source_controls()
    if not configs:
        console.print("[yellow]No source control configurations saved.[/yellow]")
        return

    console.print("\n[bold]Saved Source Control Configs[/bold]\n")
    for i, sc in enumerate(configs, 1):
        tag = " [green](default)[/green]" if sc.is_default else ""
        console.print(f"  {i}. {sc.platform} / {sc.organization} / {sc.project}{tag}")

    choice = Prompt.ask("\nEnter number to delete (or Enter to cancel)", default="")
    if not choice.strip():
        console.print("Cancelled.")
        return

    try:
        idx = int(choice) - 1
        target = configs[idx]
    except (ValueError, IndexError):
        console.print("[red]Invalid selection.[/red]")
        return

    if svc.delete_source_control(target.id):
        console.print("[green]Deleted.[/green]")
    else:
        console.print("[red]Entry not found.[/red]")


@config_app.command("use-llm")
def config_use_llm() -> None:
    """Switch the default LLM provider."""
    from src.services.config_service import ConfigService
    _pick_default_llm(ConfigService())


@config_app.command("use-azure")
def config_use_azure() -> None:
    """Switch the default Azure DevOps config."""
    from src.services.config_service import ConfigService
    _pick_default_azure(ConfigService())


@config_app.command("use-github")
def config_use_github() -> None:
    """Switch the default GitHub config."""
    from src.services.config_service import ConfigService
    _pick_default_github(ConfigService())


@config_app.command("remove-github")
def config_remove_github() -> None:
    """Remove a saved GitHub configuration entry."""
    from src.services.config_service import ConfigService

    svc = ConfigService()
    configs = [sc for sc in svc.list_source_controls() if sc.platform == "github"]
    if not configs:
        console.print("[yellow]No GitHub configurations saved.[/yellow]")
        return

    console.print("\n[bold]Saved GitHub Configs[/bold]\n")
    for i, sc in enumerate(configs, 1):
        tag = " [green](default)[/green]" if sc.is_default else ""
        console.print(f"  {i}. {sc.organization}{tag}")

    choice = Prompt.ask("\nEnter number to delete (or Enter to cancel)", default="")
    if not choice.strip():
        console.print("Cancelled.")
        return

    try:
        idx = int(choice) - 1
        target = configs[idx]
    except (ValueError, IndexError):
        console.print("[red]Invalid selection.[/red]")
        return

    if Confirm.ask(f"Delete GitHub config for '{target.organization}'?", default=False):
        svc.delete_source_control(target.id)
        console.print("[green]Deleted.[/green]")
    else:
        console.print("Cancelled.")


# ─── EXISTING COMMANDS ────────────────────────────────────────────────────────


@app.command()
def setup_tools() -> None:
    """Pre-download and cache all Semgrep rule packs for faster offline scanning.

    Run this once after installing Zero-Strike. Rules are cached in your
    Semgrep cache directory (~/.semgrep/cache) and reused on every scan.

    \b
    Free rules (no account needed) — ~600+ rules:
      p/default, p/security-audit, p/owasp-top-ten, p/cwe-top-25, p/secrets,
      p/command-injection, p/sql-injection, p/xss, p/python, p/javascript ...

    \b
    More rules (free account at semgrep.dev):
      Run: semgrep login
      Then re-run: zero-strike setup-tools
      Gets ~1000+ community rules.
    """
    import subprocess
    import tempfile
    from pathlib import Path

    from src.scanners.semgrep import _BASE_CONFIGS, _LANG_CONFIGS

    all_packs = list(_BASE_CONFIGS)
    for packs in _LANG_CONFIGS.values():
        for p in packs:
            if p not in all_packs:
                all_packs.append(p)

    console.print(f"\n[bold]Downloading {len(all_packs)} Semgrep rule packs…[/bold]")
    console.print("[dim]This only runs once. Rules are cached for all future scans.[/dim]\n")

    with tempfile.TemporaryDirectory() as tmp:
        # Create a tiny dummy file so Semgrep has something to scan
        dummy = Path(tmp) / "dummy.py"
        dummy.write_text("x = 1\n")

        cmd = ["semgrep", "--json", "--timeout", "30"]
        for pack in all_packs:
            cmd.extend(["--config", pack])
        cmd.append(str(tmp))

        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)

    failed = []
    if result.stderr:
        for line in result.stderr.splitlines():
            if "not found" in line.lower() or "error" in line.lower():
                failed.append(line.strip())

    ok_count = len(all_packs) - len(failed)
    console.print(f"[green]Downloaded:[/green] {ok_count}/{len(all_packs)} rule packs cached")

    if failed:
        console.print("\n[yellow]These packs were unavailable (skipped):[/yellow]")
        for f in failed[:10]:
            console.print(f"  [dim]{f}[/dim]")

    console.print("\n[bold]To get 1000+ rules (free):[/bold]")
    console.print("  1. Create free account at [bold]https://semgrep.dev[/bold]")
    console.print("  2. Run: [bold]semgrep login[/bold]")
    console.print("  3. Run: [bold]zero-strike setup-tools[/bold]  (re-caches with your account rules)")


@app.command()
def validate_tools() -> None:
    """Check that all required scanner binaries are installed and accessible."""
    from src.utils.tool_validator import ToolValidator
    ToolValidator().validate_all()


@app.command()
def list_models(
    ai_provider: str = typer.Option("anthropic", "--ai-provider", help="AI provider to query"),
) -> None:
    """List available AI models for the given provider."""
    models = {
        "anthropic": ["claude-opus-4-7", "claude-sonnet-4-6", "claude-haiku-4-5"],
        "openai": ["gpt-4o", "gpt-4o-mini", "gpt-4-turbo"],
        "lmstudio": ["(depends on locally loaded model)"],
        "kimi": ["moonshot-v1-8k", "moonshot-v1-32k", "moonshot-v1-128k"],
        "nvidia-nim": ["meta/llama-3.1-70b-instruct", "moonshotai/kimi-k2.6", "mistralai/mistral-7b-instruct-v0.3"],
    }
    provider_models = models.get(ai_provider.lower(), [])
    if not provider_models:
        console.print(f"[red]Unknown provider: {ai_provider}[/red]")
        raise typer.Exit(1)
    console.print(f"\n[bold]Models for {ai_provider}:[/bold]")
    for model in provider_models:
        console.print(f"  • {model}")


@app.command()
def doctor() -> None:
    """Run a full system health check — tools, environment variables, and connectivity."""
    from src.utils.doctor import run_doctor
    run_doctor()


@app.command()
def generate_report(
    scan_result_path: str = typer.Option(..., "--from", help="Path to scan_result.json from a previous run"),
    output: str = typer.Option("./reports", "--output", help="Output directory for report"),
) -> None:
    """Re-generate a PDF report from a previously saved scan result JSON."""
    import json
    from pathlib import Path
    from src.schemas.scan_result import ScanResult
    from src.reporting.generator import ReportGenerator

    path = Path(scan_result_path)
    if not path.exists():
        console.print(f"[red]File not found: {scan_result_path}[/red]")
        raise typer.Exit(1)

    scan_result = ScanResult.model_validate(json.loads(path.read_text()))
    output_path = ReportGenerator().generate(scan_result, Path(output))
    console.print(f"[green]Report generated:[/green] {output_path}")


if __name__ == "__main__":
    app()
