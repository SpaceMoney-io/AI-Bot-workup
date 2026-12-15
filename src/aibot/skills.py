"""Load markdown skill playbooks on demand."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class Skill:
    name: str
    description: str
    body: str
    path: Path


def _parse(text: str, path: Path) -> Skill | None:
    name = path.stem
    description = ""
    body = text
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            header = text[3:end]
            body = text[end + 4 :].strip()
            for line in header.splitlines():
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                if key.strip() == "name":
                    name = value.strip()
                elif key.strip() == "description":
                    description = value.strip()
    if not body.strip():
        return None
    return Skill(name=name, description=description, body=body.strip(), path=path)


def discover(extra_dirs: list[Path] | None = None) -> list[Skill]:
    roots = [Path(__file__).resolve().parent / "bundled_skills"]
    roots.extend(extra_dirs or [])
    found: dict[str, Skill] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.glob("*.md")):
            skill = _parse(path.read_text(encoding="utf-8"), path)
            if skill is not None:
                found[skill.name] = skill
    return list(found.values())


def index_text(skills: list[Skill]) -> str:
    if not skills:
        return ""
    return "\n".join(f"- {skill.name}: {skill.description}" for skill in skills)
