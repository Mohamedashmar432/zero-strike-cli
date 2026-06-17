from __future__ import annotations

from pydantic import BaseModel


class TechStack(BaseModel):
    language: str
    framework: str | None = None
    package_manager: str | None = None
    additional_languages: list[str] = []
