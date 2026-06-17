from __future__ import annotations

from pathlib import Path

from src.schemas.tech_stack import TechStack

_INDICATORS: list[tuple[str, str, str | None, str | None]] = [
    # (filename_pattern, language, framework_hint, pkg_manager)
    ("requirements.txt", "Python", None, "pip"),
    ("Pipfile", "Python", None, "pipenv"),
    ("pyproject.toml", "Python", None, "poetry"),
    ("setup.py", "Python", None, "pip"),
    ("package.json", "JavaScript/TypeScript", None, "npm"),
    ("yarn.lock", "JavaScript/TypeScript", None, "yarn"),
    ("pom.xml", "Java", "Maven", "mvn"),
    ("build.gradle", "Java", "Gradle", "gradle"),
    ("*.csproj", ".NET", None, "dotnet"),
    ("go.mod", "Go", None, "go"),
    ("composer.json", "PHP", None, "composer"),
    ("Gemfile", "Ruby", None, "bundler"),
    ("Cargo.toml", "Rust", None, "cargo"),
]


class TechDetector:
    def detect(self, repo_path: Path) -> TechStack:
        detected: list[tuple[str, str | None, str | None]] = []

        for pattern, language, framework, pkg_manager in _INDICATORS:
            if "*" in pattern:
                suffix = pattern.lstrip("*")
                found = any(repo_path.rglob(f"*{suffix}"))
            else:
                found = (repo_path / pattern).exists() or any(repo_path.rglob(pattern))

            if found:
                detected.append((language, framework, pkg_manager))

        if not detected:
            return TechStack(language="Unknown")

        primary_language, primary_framework, primary_pkg = detected[0]
        additional = list({lang for lang, _, _ in detected[1:] if lang != primary_language})

        return TechStack(
            language=primary_language,
            framework=primary_framework,
            package_manager=primary_pkg,
            additional_languages=additional,
        )
