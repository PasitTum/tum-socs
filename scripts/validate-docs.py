#!/usr/bin/env python3
"""
Documentation quality gate for TUM-SOCS (RFC-DOCS-001):
1. Validates UTF-8 encoding and rejects stray control/replacement characters in governed Markdown files.
2. Verifies relative Markdown file links in governed docs resolve to existing files in the repository.
3. Ensures Mermaid fenced code blocks are balanced across all Markdown files.
4. Performs YAML syntax checks on .coderabbit.yaml and .github/workflows/*.yml when PyYAML is available.
"""

from __future__ import annotations

import pathlib
import re
import sys
import urllib.parse

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

GOVERNED_LINK_FILES = [
    REPO_ROOT / "README.md",
    REPO_ROOT / "README-PLATFORMS.md",
    REPO_ROOT / "CONTRIBUTING.md",
    REPO_ROOT / "GIT_FLOW.md",
    REPO_ROOT / "SECURITY.md",
    REPO_ROOT / "AGENTS.md",
    REPO_ROOT / "docs" / "RFC-DOCS-001.md",
    REPO_ROOT / "docs" / "PROJECT_VISION.md",
    REPO_ROOT / "docs" / "ROADMAP.md",
    REPO_ROOT / "docs" / "FEATURES.md",
    REPO_ROOT / "docs" / "RFC_TUM_OPEN_SIEM.md",
    REPO_ROOT / "docs" / "AI_CODE_REVIEW_STRATEGY.md",
    REPO_ROOT / "docs" / "INSTALL.md",
    REPO_ROOT / "docs" / "INSTALL_AND_QUICKSTART_GUIDE.md",
    REPO_ROOT / ".github" / "copilot-instructions.md",
]

for sub in ("architecture", "development", "security", "features", "ai"):
    subdir = REPO_ROOT / "docs" / sub
    if subdir.exists():
        GOVERNED_LINK_FILES.extend(sorted(subdir.rglob("*.md")))

# Matches Markdown links [label](target) while ignoring inline images ![alt](...) if desired; we check both.
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
CODE_FENCE_RE = re.compile(r"^\s*```")


def strip_fenced_code_blocks(text: str) -> list[tuple[int, str]]:
    """Returns (1-based line_no, line_text) outside fenced code blocks."""
    out: list[tuple[int, str]] = []
    in_fence = False
    for idx, line in enumerate(text.splitlines(), start=1):
        if CODE_FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append((idx, line))
    return out


def check_markdown_encoding_and_mermaid(path: pathlib.Path, errors: list[str]) -> str | None:
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{path.relative_to(REPO_ROOT)}: invalid UTF-8 ({exc})")
        return None

    if "\ufffd" in text:
        errors.append(f"{path.relative_to(REPO_ROOT)}: contains Unicode replacement character U+FFFD (possible mojibake)")

    for ctrl_name, ctrl_char in (("\\f", "\f"), ("\\b", "\b")):
        if ctrl_char in text:
            errors.append(f"{path.relative_to(REPO_ROOT)}: contains stray control character {ctrl_name}")

    # Check balanced fenced blocks (including mermaid)
    fence_count = sum(1 for line in text.splitlines() if CODE_FENCE_RE.match(line))
    if fence_count % 2 != 0:
        errors.append(f"{path.relative_to(REPO_ROOT)}: unbalanced ``` fenced code block count ({fence_count})")

    return text


def check_links(path: pathlib.Path, text: str, errors: list[str]) -> None:
    for line_no, line in strip_fenced_code_blocks(text):
        for match in LINK_RE.finditer(line):
            target = match.group(1).strip()
            if not target:
                continue
            # Handle optional title in [text](path "title")
            if " " in target and not target.startswith("<"):
                target = target.split(" ", 1)[0]
            target = target.strip("<>")

            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue

            parsed = urllib.parse.urlparse(target)
            rel_path = urllib.parse.unquote(parsed.path)
            if not rel_path:
                continue

            resolved = (path.parent / rel_path).resolve()
            if not resolved.exists():
                errors.append(f"{path.relative_to(REPO_ROOT)}:{line_no}: broken relative link '{target}'")


def check_yaml_files(errors: list[str]) -> None:
    try:
        import yaml  # type: ignore
    except ImportError:
        return

    yaml_targets = [REPO_ROOT / ".coderabbit.yaml"]
    wf_dir = REPO_ROOT / ".github" / "workflows"
    if wf_dir.exists():
        yaml_targets.extend(sorted(wf_dir.glob("*.yml")))
        yaml_targets.extend(sorted(wf_dir.glob("*.yaml")))

    for ypath in yaml_targets:
        if not ypath.exists():
            continue
        try:
            yaml.safe_load(ypath.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{ypath.relative_to(REPO_ROOT)}: invalid YAML ({exc})")


def main() -> int:
    errors: list[str] = []

    seen: set[pathlib.Path] = set()
    for path in GOVERNED_LINK_FILES:
        if path in seen or not path.exists():
            if not path.exists():
                errors.append(f"Missing governed file: {path.relative_to(REPO_ROOT)}")
            continue
        seen.add(path)
        text = check_markdown_encoding_and_mermaid(path, errors)
        if text is not None:
            check_links(path, text, errors)

    check_yaml_files(errors)

    if errors:
        print("Documentation validation failed:")
        for err in errors:
            print(f" - {err}")
        return 1

    print(f"Documentation validation passed ({len(seen)} governed Markdown files checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
