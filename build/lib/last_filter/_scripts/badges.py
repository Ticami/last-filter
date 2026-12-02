#!/usr/bin/env python3
"""Detect a project's stack and print shields.io badges (Markdown) for the README.

    python badges.py [PATH]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# name -> (label, color, logo, logo color)
BADGES = {
    "python": ("Python", "3776AB", "python", "white"),
    "flask": ("Flask", "000000", "flask", "white"),
    "django": ("Django", "092E20", "django", "white"),
    "fastapi": ("FastAPI", "009688", "fastapi", "white"),
    "streamlit": ("Streamlit", "FF4B4B", "streamlit", "white"),
    "pytest": ("pytest", "0A9EDC", "pytest", "white"),
    "node": ("Node.js", "339933", "nodedotjs", "white"),
    "express": ("Express", "000000", "express", "white"),
    "react": ("React", "20232A", "react", "61DAFB"),
    "vue": ("Vue", "4FC08D", "vuedotjs", "white"),
    "vite": ("Vite", "646CFF", "vite", "white"),
    "typescript": ("TypeScript", "3178C6", "typescript", "white"),
    "javascript": ("JavaScript", "F7DF1E", "javascript", "black"),
    "java": ("Java", "ED8B00", "openjdk", "white"),
    "go": ("Go", "00ADD8", "go", "white"),
    "rust": ("Rust", "000000", "rust", "white"),
    "docker": ("Docker", "2496ED", "docker", "white"),
    "postgres": ("PostgreSQL", "4169E1", "postgresql", "white"),
    "sqlite": ("SQLite", "003B57", "sqlite", "white"),
    "selenium": ("Selenium", "43B02A", "selenium", "white"),
}
PY_DEPS = {"flask": "flask", "django": "django", "fastapi": "fastapi", "streamlit": "streamlit", "pytest": "pytest",
           "selenium": "selenium", "psycopg": "postgres", "psycopg2": "postgres"}
JS_DEPS = {"express": "express", "react": "react", "vue": "vue", "vite": "vite", "typescript": "typescript"}


def detect(root: Path) -> list[str]:
    found: list[str] = []

    def add(k: str):
        if k not in found:
            found.append(k)

    texts = []
    for req in list(root.glob("requirements*.txt")) + list(root.glob("*/requirements*.txt")) + list(root.glob("pyproject.toml")):
        texts.append(req.read_text(encoding="utf-8", errors="ignore").lower())
    if texts or any(root.glob("*.py")):
        add("python")
    blob = "\n".join(texts)
    for dep, key in PY_DEPS.items():
        if dep in blob:
            add(key)
    for pj in [root / "package.json", *root.glob("*/package.json")]:
        if pj.is_file() and "node_modules" not in pj.parts:
            add("node")
            try:
                data = json.loads(pj.read_text(encoding="utf-8"))
            except ValueError:
                continue
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            for dep, key in JS_DEPS.items():
                if dep in deps:
                    add(key)
    if any(root.rglob("*.java")):
        add("java")
    if (root / "go.mod").is_file():
        add("go")
    if (root / "Cargo.toml").is_file():
        add("rust")
    if (root / "Dockerfile").is_file() or (root / "docker-compose.yml").is_file():
        add("docker")
    if any(root.rglob("*.sqlite*")) or "sqlite" in blob:
        add("sqlite")
    return found


def badge(key: str) -> str:
    label, color, logo, logo_color = BADGES[key]
    return f"![{label}](https://img.shields.io/badge/{label.replace('-', '--').replace(' ', '%20')}-{color}?logo={logo}&logoColor={logo_color})"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    root = Path(args[0] if args else ".").resolve()
    keys = detect(root)
    print("\n".join(badge(k) for k in keys) if keys else "(no known technology detected)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
