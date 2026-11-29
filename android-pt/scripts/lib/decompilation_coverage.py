#!/usr/bin/env python3
"""Summarize JADX reconstruction failures without overstating package ownership."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def tool_results(path: Path | None) -> list[dict]:
    if path is None or not path.is_file():
        return []
    results = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3:
            continue
        label, status, log = parts
        try:
            exit_code = int(status)
        except ValueError:
            continue
        results.append({"tool": label, "exit_code": exit_code, "log": str(path.parent / log)})
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--jadx-dir", type=Path, required=True)
    parser.add_argument("--apktool-dir", type=Path)
    parser.add_argument("--app-package", default="")
    parser.add_argument("--decompile-status", type=int, default=0)
    parser.add_argument("--tool-status", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    args = parser.parse_args()

    sources = args.jadx_dir / "sources"
    package_path = args.app_package.replace(".", "/").strip("/")
    files = sorted([*sources.rglob("*.java"), *sources.rglob("*.kt")]) if sources.is_dir() else []
    details = []
    totals = {
        "source_files": len(files),
        "files_with_error_markers": 0,
        "jadx_error_markers": 0,
        "jadx_warning_markers": 0,
        "failed_methods": 0,
        "app_package_error_files": 0,
        "app_package_error_markers": 0,
        "app_package_failed_methods": 0,
        "outside_app_package_error_files": 0,
        "outside_app_package_error_markers": 0,
        "outside_app_package_failed_methods": 0,
    }

    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        errors = text.count("JADX ERROR")
        warnings = text.count("JADX WARN")
        failed_methods = text.count("Method not decompiled:")
        if not errors and not failed_methods:
            totals["jadx_warning_markers"] += warnings
            continue
        relative = path.relative_to(sources).as_posix()
        in_app_package = bool(package_path) and (
            relative == package_path or relative.startswith(f"{package_path}/")
        )
        scope = "app_package" if in_app_package else "outside_app_package"
        details.append(
            {
                "path": relative,
                "scope": scope,
                "jadx_error_markers": errors,
                "failed_methods": failed_methods,
            }
        )
        totals["files_with_error_markers"] += 1
        totals["jadx_error_markers"] += errors
        totals["jadx_warning_markers"] += warnings
        totals["failed_methods"] += failed_methods
        totals[f"{scope}_error_files"] += 1
        totals[f"{scope}_error_markers"] += errors
        totals[f"{scope}_failed_methods"] += failed_methods

    tools = tool_results(args.tool_status)
    jadx_failed = any(
        item["exit_code"] != 0 and item["tool"].startswith("jadx") for item in tools
    ) if tools else args.decompile_status != 0
    if not files:
        status = "no_jadx_sources"
    elif totals["app_package_error_markers"] or totals["app_package_failed_methods"]:
        status = "partial_app_package"
    elif jadx_failed or totals["outside_app_package_error_markers"] or totals["outside_app_package_failed_methods"]:
        status = "partial_outside_app_package" if package_path else "partial_unscoped"
    else:
        status = "complete"

    smali_files = 0
    if args.apktool_dir and args.apktool_dir.is_dir():
        smali_files = sum(1 for _ in args.apktool_dir.rglob("*.smali"))
    document = {
        "schema_version": "1.0",
        "status": status,
        "app_package": args.app_package,
        "package_scope_note": (
            "Package-prefix classification cannot prove ownership of code stored under other namespaces."
        ),
        "jadx_dir": str(args.jadx_dir),
        "apktool_fallback": {"available": smali_files > 0, "smali_files": smali_files},
        "tool_results": tools,
        "counts": totals,
        "affected_files": details,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

    label = {
        "complete": "COMPLETE",
        "partial_app_package": "PARTIAL — failures under detected app package",
        "partial_outside_app_package": "PARTIAL — failures outside detected app package",
        "partial_unscoped": "PARTIAL — app package unavailable",
        "no_jadx_sources": "PARTIAL — no JADX sources",
    }[status]
    lines = [
        "# Decompilation Coverage",
        "",
        f"**Status**: {label}",
        f"**Detected app package**: `{args.app_package or 'unknown'}`",
        "",
        "| Metric | Count |",
        "|---|---:|",
        f"| Java/Kotlin source files | {totals['source_files']} |",
        f"| Files with JADX error markers | {totals['files_with_error_markers']} |",
        f"| Methods not reconstructed | {totals['failed_methods']} |",
        f"| Error files under app package | {totals['app_package_error_files']} |",
        f"| Failed methods under app package | {totals['app_package_failed_methods']} |",
        f"| Error files outside app package | {totals['outside_app_package_error_files']} |",
        f"| Failed methods outside app package | {totals['outside_app_package_failed_methods']} |",
        f"| Apktool Smali fallback files | {smali_files} |",
        "",
        "> Package-prefix classification cannot prove ownership of code stored under other namespaces. "
        "Review affected files and Smali when a security-relevant flow crosses those boundaries.",
        "",
    ]
    if details:
        lines += ["## Affected Files", "", "| Scope | File | Errors | Failed methods |", "|---|---|---:|---:|"]
        for item in details:
            lines.append(
                f"| {item['scope']} | `{item['path']}` | {item['jadx_error_markers']} | {item['failed_methods']} |"
            )
        lines.append("")
    args.markdown.write_text("\n".join(lines), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
