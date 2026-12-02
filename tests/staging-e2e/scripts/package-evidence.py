#!/usr/bin/env python3
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Immutable QA Evidence Packager & Multi-Tester Allure Report Merger.

Packages raw QA artifacts (Playwright traces, xUnit TRX, k6 JSON, OWASP ZAP reports,
and one or more tester allure-results directories) into a timestamped off-Git evidence
bundle with ISO-8601 UTC metadata, Git Commit SHA, host disclosure, and manifest.sha256
per ISO/IEC/IEEE 29119 and EI-VS v2.0.0 Rule 5.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys


def git_value(repo_root: pathlib.Path, args: list[str]) -> str:
    try:
        out = subprocess.check_output(
            ["git", *args],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except Exception:
        return "unknown"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def is_inside(child: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Merge Allure results from multiple testers and create a SHA-256 evidence bundle."
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Destination directory OUTSIDE the Git repository (e.g., ~/tum-qa-evidence/run-01).",
    )
    parser.add_argument(
        "--tester",
        default=os.environ.get("USERNAME") or os.environ.get("USER") or "unknown",
        help="Tester identifier(s) recorded in metadata (e.g., 'tester-a,tester-b').",
    )
    parser.add_argument(
        "--allure-dir",
        action="append",
        default=[],
        help="Path to an allure-results directory (repeat to merge Tester A + Tester B results).",
    )
    parser.add_argument(
        "--artifact",
        action="append",
        default=[],
        help="Additional evidence file or directory to include (k6 JSON, TRX, ZAP HTML, logs).",
    )
    parser.add_argument(
        "--allow-in-repo",
        action="store_true",
        help="Allow writing inside the Git repo (not recommended; raw evidence must stay off Git).",
    )
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parents[3]
    out_dir = pathlib.Path(args.out_dir).expanduser().resolve()

    if is_inside(out_dir, repo_root) and not args.allow_in_repo:
        print(
            f"ERROR: Refusing to write raw evidence inside Git repo ({out_dir}). "
            "Pass an external path or --allow-in-repo.",
            file=sys.stderr,
        )
        return 2

    if out_dir.exists() and any(out_dir.iterdir()):
        print(
            f"ERROR: Destination directory is not empty ({out_dir}). "
            "Use a fresh directory per test run to prevent stale evidence contamination.",
            file=sys.stderr,
        )
        return 2

    allure_sources: list[pathlib.Path] = []
    for src_str in args.allure_dir:
        src = pathlib.Path(src_str).expanduser().resolve()
        if is_inside(out_dir, src) or is_inside(src, out_dir):
            print(
                f"ERROR: Overlapping --allure-dir ({src}) and --out-dir ({out_dir}).",
                file=sys.stderr,
            )
            return 2
        if not src.is_dir():
            print(f"WARNING: allure-dir not found, skipping: {src}", file=sys.stderr)
            continue
        allure_sources.append(src)

    artifact_sources: list[pathlib.Path] = []
    for src_str in args.artifact:
        src = pathlib.Path(src_str).expanduser().resolve()
        if is_inside(out_dir, src) or is_inside(src, out_dir):
            print(
                f"ERROR: Overlapping --artifact ({src}) and --out-dir ({out_dir}).",
                file=sys.stderr,
            )
            return 2
        if not src.exists():
            print(f"WARNING: artifact not found, skipping: {src}", file=sys.stderr)
            continue
        artifact_sources.append(src)

    out_dir.mkdir(parents=True, exist_ok=True)
    merged_allure = out_dir / "allure-results"
    artifacts_dir = out_dir / "artifacts"
    merged_allure.mkdir(exist_ok=True)
    artifacts_dir.mkdir(exist_ok=True)

    merged_count = 0
    for src in allure_sources:
        for item in src.rglob("*"):
            if item.is_file():
                # Preserve exact filenames so Allure result JSON "source" attachment links remain valid.
                target = merged_allure / item.name
                if target.exists():
                    print(
                        f"ERROR: Duplicate Allure filename collision across inputs: {item.name}",
                        file=sys.stderr,
                    )
                    return 2
                shutil.copy2(item, target)
                merged_count += 1

    for idx, src in enumerate(artifact_sources, start=1):
        # Namespace each input so identical basenames from different testers never overwrite each other.
        slot = artifacts_dir / f"input-{idx:02d}"
        slot.mkdir(exist_ok=True)
        dest = slot / src.name
        if src.is_dir():
            shutil.copytree(src, dest)
        else:
            shutil.copy2(src, dest)

    report_generated = False
    allure_bin = shutil.which("allure")
    if merged_count > 0 and allure_bin:
        report_dir = out_dir / "allure-report"
        res = subprocess.run(
            [allure_bin, "generate", str(merged_allure), "-o", str(report_dir), "--clean"],
            check=False,
        )
        report_generated = res.returncode == 0

    metadata = {
        "schema": "tum-opensiem-qa-evidence-v1",
        "generatedAtUtc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "tester": args.tester,
        "gitCommitSha": git_value(repo_root, ["rev-parse", "HEAD"]),
        "gitBranch": git_value(repo_root, ["rev-parse", "--abbrev-ref", "HEAD"]),
        "gitDirty": bool(git_value(repo_root, ["status", "--porcelain"])),
        "host": {
            "os": platform.platform(),
            "python": platform.python_version(),
            "machine": platform.machine(),
            "logicalCpus": os.cpu_count(),
        },
        "mergedAllureFiles": merged_count,
        "allureReportGenerated": report_generated,
    }
    metadata_path = out_dir / "run-metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")

    manifest_path = out_dir / "manifest.sha256"
    lines: list[str] = []
    for path in sorted(p for p in out_dir.rglob("*") if p.is_file() and p != manifest_path):
        rel = path.relative_to(out_dir).as_posix()
        lines.append(f"{sha256_file(path)}  {rel}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

    print(json.dumps({
        "evidenceDir": str(out_dir),
        "filesHashed": len(lines),
        "mergedAllureFiles": merged_count,
        "allureReportGenerated": report_generated,
        "manifest": str(manifest_path),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
