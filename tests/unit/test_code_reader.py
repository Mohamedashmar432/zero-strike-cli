from pathlib import Path

import pytest

from src.analyzers.tools.code_reader import read_code_context


def _make_file(tmp_path: Path, name: str, lines: list[str]) -> Path:
    f = tmp_path / name
    f.write_text("\n".join(lines))
    return f


def test_returns_context_around_line(tmp_path: Path):
    _make_file(tmp_path, "app.py", [f"line {i}" for i in range(1, 21)])
    result = read_code_context("app.py", line_number=10, context_lines=2, repo_path=tmp_path)
    assert "context" in result
    assert ">>> " in result["context"]
    assert result["vulnerable_line"] == 10


def test_marks_vulnerable_line(tmp_path: Path):
    _make_file(tmp_path, "app.py", ["safe", "VULNERABLE", "safe"])
    result = read_code_context("app.py", line_number=2, context_lines=1, repo_path=tmp_path)
    assert ">>>" in result["context"]
    assert "VULNERABLE" in result["context"]


def test_file_not_found_returns_error(tmp_path: Path):
    result = read_code_context("nonexistent.py", line_number=1, repo_path=tmp_path)
    assert "error" in result


def test_path_traversal_rejected(tmp_path: Path):
    result = read_code_context("../../etc/passwd", line_number=1, repo_path=tmp_path)
    assert "error" in result
    assert "traversal" in result["error"].lower()


def test_absolute_path_rejected(tmp_path: Path):
    result = read_code_context("/etc/passwd", line_number=1, repo_path=tmp_path)
    assert "error" in result


def test_context_clamped_at_file_boundaries(tmp_path: Path):
    _make_file(tmp_path, "small.py", ["only one line"])
    result = read_code_context("small.py", line_number=1, context_lines=10, repo_path=tmp_path)
    assert "error" not in result
    assert "only one line" in result["context"]
