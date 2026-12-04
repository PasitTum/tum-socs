#!/usr/bin/env python3
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""
Public repository commercial & internal leakage gate (AGENTS.md Section 6):
1. Rejects private Jira URLs (e.g. *.atlassian.net/browse/*).
2. Rejects forbidden internal/commercial paths (docs/internal/, *.private.md, *.confidential.md,
   docs/ROADMAP.md, Tum.Log/docs/09_CTO_*).
3. Rejects NDA/confidential classification banners and leaked commercial packaging/pricing markers.
Usage: python scripts/check-leakage.py [--self-test]
"""
from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

EXEMPT = {"scripts/check-leakage.py"}

BANNED_PATHS = [
    (re.compile(r"^docs/internal/"), "internal documentation directory must stay in TUMOhm/tum-socs-internal"),
    (re.compile(r"\.(?:private|confidential)\.md$", re.I), "private/confidential markdown must stay out of public repo"),
    (re.compile(r"^docs/ROADMAP\.md$"), "commercial/licensing roadmap must stay in TUMOhm/tum-socs-internal"),
    (re.compile(r"^Tum\.Log/docs/09_CTO_"), "enterprise scaling/commercial roadmap must stay in TUMOhm/tum-socs-internal"),
]

BANNED_CONTENT = [
    (re.compile(r"https?://[a-z0-9.-]+\.atlassian\.net/browse/", re.I), "private Jira issue URL"),
    (re.compile(r"COMMERCIAL\s*/\s*CLIENT-FACING\s+WITH\s+NDA", re.I), "NDA commercial classification banner"),
    (re.compile(r"CONFIDENTIAL\s*/\s*INTERNAL", re.I), "internal confidential classification banner"),
    (re.compile(r"TUMLOG\s+COMMERCIAL\s+PACKAGING\s+TIERS", re.I), "commercial packaging tiers table"),
    (re.compile(r"Standalone\s+Unicorn\s+Roadmap", re.I), "internal commercial scaling roadmap"),
    (re.compile(r"Reference\s+Target\s+BSL\s+1\.1\s+Terms", re.I), "unpublished licensing strategy draft"),
    (re.compile(r"฿\s*(?:150,000|1,500,000)"), "internal commercial pricing figure"),
]


def tracked_files(root: pathlib.Path) -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
        return [p for p in out.decode("utf-8").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        return [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def read_text(path: pathlib.Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def check(root: pathlib.Path, files: list[str]) -> list[str]:
    errors: list[str] = []
    for rel in files:
        if rel in EXEMPT:
            continue

        for path_re, reason in BANNED_PATHS:
            if path_re.search(rel):
                errors.append(f"{rel}: {reason}")

        text = read_text(root / rel)
        if text is None:
            continue

        for content_re, label in BANNED_CONTENT:
            if m := content_re.search(text):
                line = text.count("\n", 0, m.start()) + 1
                errors.append(f"{rel}:{line}: {label} detected (move to private TUMOhm/tum-socs-internal)")
    return errors


def self_test() -> None:
    cases = {
        "docs/OK.md": "# Public Architecture\nClean public documentation.\n",
        "docs/CONTRIB.md": "Link GitHub PRs inside internal TS-* Jira tickets.\n",
        "docs/leak-jira.md": "Tracking: https://example.atlassian.net/browse/TS-999\n",
        "docs/leak-nda.md": "**Classification:** COMMERCIAL / CLIENT-FACING WITH NDA\n",
        "docs/leak-conf.md": "**Classification:** CONFIDENTIAL / INTERNAL & ENTERPRISE REVIEW\n",
        "docs/leak-price.md": "Enterprise tier price: ฿150,000 / Node\n",
        "docs/internal/secret.md": "# Secret\n",
        "notes.private.md": "# Private\n",
        "docs/ROADMAP.md": "# Roadmap\n",
        "Tum.Log/docs/09_CTO_ENTERPRISE_SCALE_ROADMAP_2026_2029.md": "# Scale\n",
    }
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for rel, body in cases.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding="utf-8")
        errors = check(root, list(cases))
        joined = "\n".join(errors)
        for expected in [
            "docs/leak-jira.md:1: private Jira issue URL",
            "docs/leak-nda.md:1: NDA commercial classification banner",
            "docs/leak-conf.md:1: internal confidential classification banner",
            "docs/leak-price.md:1: internal commercial pricing figure",
            "docs/internal/secret.md: internal documentation directory",
            "notes.private.md: private/confidential markdown",
            "docs/ROADMAP.md: commercial/licensing roadmap",
            "Tum.Log/docs/09_CTO_ENTERPRISE_SCALE_ROADMAP_2026_2029.md: enterprise scaling/commercial roadmap",
        ]:
            assert expected in joined, f"self-test: missing '{expected}' in:\n{joined}"
        for clean in ["docs/OK.md", "docs/CONTRIB.md"]:
            assert clean not in joined, f"self-test: false positive on {clean}:\n{joined}"
    print("check-leakage self-test passed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    files = tracked_files(REPO_ROOT)
    errors = check(REPO_ROOT, files)
    for e in errors:
        print(f"::error::{e}" if "GITHUB_ACTIONS" in os.environ else e)
    print(f"Leakage gate: {len(files)} tracked files checked, {len(errors)} violation(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
