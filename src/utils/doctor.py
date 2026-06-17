from __future__ import annotations

import os
import shutil
import sys

from rich.console import Console
from rich.table import Table

console = Console()

_ENV_VARS = [
    "AZURE_PAT",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
]

_TOOLS = ["semgrep", "gitleaks", "osv-scanner", "git"]


def run_doctor() -> None:
    console.print("\n[bold]Zero-Strike System Health Check[/bold]\n")

    _check_python_version()
    _check_tools()
    _check_env_vars()


def _check_python_version() -> None:
    table = Table(title="Python", show_header=False)
    table.add_column("Key", style="cyan")
    table.add_column("Value")
    v = sys.version_info
    ok = v >= (3, 11)
    status = "[green]OK[/green]" if ok else "[red]Python 3.11+ required[/red]"
    table.add_row("Version", f"{v.major}.{v.minor}.{v.micro} {status}")
    console.print(table)


def _check_tools() -> None:
    table = Table(title="Required Tools", show_header=True, header_style="bold")
    table.add_column("Tool", style="cyan")
    table.add_column("Status")
    for tool in _TOOLS:
        found = shutil.which(tool) is not None
        table.add_row(tool, "[green]Found[/green]" if found else "[red]Missing[/red]")
    console.print(table)


def _check_env_vars() -> None:
    table = Table(title="Environment Variables", show_header=True, header_style="bold")
    table.add_column("Variable", style="cyan")
    table.add_column("Status")
    for var in _ENV_VARS:
        present = bool(os.environ.get(var))
        table.add_row(var, "[green]Set[/green]" if present else "[yellow]Not set[/yellow]")
    console.print(table)
    console.print("\n[dim]Not all variables are required — only set what your chosen provider needs.[/dim]")
