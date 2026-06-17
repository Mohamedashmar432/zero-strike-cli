from __future__ import annotations

from pathlib import Path


def read_code_context(
    file_path: str,
    line_number: int,
    context_lines: int = 5,
    repo_path: Path | None = None,
) -> dict:
    if ".." in file_path or file_path.startswith("/"):
        return {"error": f"Invalid file path (path traversal rejected): {file_path}"}

    base = (repo_path or Path(".")).resolve()
    full_path = base / file_path

    if not full_path.exists():
        return {"error": f"File not found: {file_path}"}

    try:
        lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return {"error": f"Could not read file: {exc}"}

    total = len(lines)
    start = max(0, line_number - context_lines - 1)
    end = min(total, line_number + context_lines)

    numbered = [
        f"{'>>>' if i + 1 == line_number else '   '} {i + 1:4d} | {lines[i]}"
        for i in range(start, end)
    ]

    return {
        "file": file_path,
        "vulnerable_line": line_number,
        "total_lines": total,
        "context": "\n".join(numbered),
    }
