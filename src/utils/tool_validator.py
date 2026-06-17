from __future__ import annotations

import shutil

from rich.console import Console
from rich.table import Table

console = Console()

_REQUIRED_TOOLS: dict[str, str] = {
    "semgrep": "pip install semgrep",
    "gitleaks": "winget install Gitleaks.Gitleaks",
    "osv-scanner": "winget install Google.OSVScanner",
}


class ToolValidator:
    def validate_all(self) -> None:
        table = Table(title="Scanner Tool Status", show_header=True, header_style="bold")
        table.add_column("Tool", style="cyan")
        table.add_column("Status")
        table.add_column("Install Command")

        all_present = True
        for tool, install_cmd in _REQUIRED_TOOLS.items():
            found = shutil.which(tool) is not None
            if not found:
                all_present = False
            status = "[green]Found[/green]" if found else "[red]Missing[/red]"
            table.add_row(tool, status, "" if found else install_cmd)

        console.print(table)

        if not all_present:
            console.print("\n[red]Install missing tools before running a scan.[/red]")
            raise SystemExit(1)
        console.print("\n[green]All tools available.[/green]")

    def assert_all_present(self) -> None:
        missing = [t for t in _REQUIRED_TOOLS if shutil.which(t) is None]
        if missing:
            cmds = "\n".join(f"  {t}: {_REQUIRED_TOOLS[t]}" for t in missing)
            raise RuntimeError(
                f"Missing required scanner(s): {', '.join(missing)}\n\nInstall with:\n{cmds}"
            )
