from pathlib import Path

import pytest

from src.utils.tech_detector import TechDetector


@pytest.fixture()
def tmp_repo(tmp_path: Path) -> Path:
    return tmp_path


def test_detects_python(tmp_repo: Path):
    (tmp_repo / "requirements.txt").write_text("flask==3.0.0")
    stack = TechDetector().detect(tmp_repo)
    assert stack.language == "Python"
    assert stack.package_manager == "pip"


def test_detects_node(tmp_repo: Path):
    (tmp_repo / "package.json").write_text("{}")
    stack = TechDetector().detect(tmp_repo)
    assert "JavaScript" in stack.language


def test_detects_java_maven(tmp_repo: Path):
    (tmp_repo / "pom.xml").write_text("<project/>")
    stack = TechDetector().detect(tmp_repo)
    assert stack.language == "Java"
    assert stack.framework == "Maven"


def test_detects_go(tmp_repo: Path):
    (tmp_repo / "go.mod").write_text("module example.com")
    stack = TechDetector().detect(tmp_repo)
    assert stack.language == "Go"


def test_unknown_stack(tmp_repo: Path):
    stack = TechDetector().detect(tmp_repo)
    assert stack.language == "Unknown"


def test_polyglot_repo(tmp_repo: Path):
    (tmp_repo / "requirements.txt").write_text("flask")
    (tmp_repo / "package.json").write_text("{}")
    stack = TechDetector().detect(tmp_repo)
    assert stack.language == "Python"
    assert "JavaScript/TypeScript" in stack.additional_languages
