#!/usr/bin/env python3
"""Render a report from normalized Android PT findings."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

WEIGHTS = {"Critical": 10, "High": 8, "Medium": 5, "Low": 2, "Info": 0.5}
PENALTIES = {"Critical": 20, "High": 10, "Medium": 4, "Low": 1, "Info": 0.2}


def risk_label(score: float) -> str:
    if score >= 9: return "CRITICAL"
    if score >= 7: return "HIGH"
    if score >= 4: return "MEDIUM"
    if score >= 1: return "LOW"
    return "INFO"


def grade(score: int) -> str:
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 40: return "E"
    return "F"


def load_source(findings_dir: Path, source: str) -> str:
    filename, _, anchor = source.partition("#")
    path = findings_dir / filename
    if not path.is_file():
        return ""
    text = path.read_text(encoding="utf-8", errors="replace")
    if not anchor:
        return text.strip()
    sections = []
    current = []
    for line in text.splitlines():
        if line.startswith("## ") and current:
            sections.append("\n".join(current))
            current = []
        if line.startswith("## ") or current:
            current.append(line)
    if current: sections.append("\n".join(current))
    try:
        return sections[int(anchor.rsplit("-", 1)[1]) - 1].strip()
    except (IndexError, ValueError):
        return ""


def render_group(title: str, items: list[dict], findings_dir: Path) -> list[str]:
    lines = [f"## {title}", ""]
    if not items:
        return lines + ["None.", ""]
    for number, item in enumerate(items, 1):
        references = item.get("validation_evidence", [])
        evidence_lines = [f"- Validation evidence: {', '.join(references)}"] if references else []
        lines += [f"### {number}. {item['title']}", "",
                  f"- ID: `{item['id']}`",
                  f"- Severity: {item['severity']}",
                  f"- Confidence: {item['confidence']}",
                  f"- Validation status: {item['validation_status']}",
                  f"- Validation rationale: {item.get('validation_rationale') or 'Scanner classification; independent review not yet recorded'}",
                  *evidence_lines,
                  f"- MASVS: {', '.join(item['masvs_controls']) or 'Unmapped'}",
                  f"- MASWE: {', '.join(item.get('maswe_weaknesses', [])) or 'Unmapped'}",
                  f"- MASTG tests: {', '.join(item.get('mastg_tests', [])) or 'Unmapped'}",
                  f"- Source: `{item['source_markdown']}`", ""]
        source = load_source(findings_dir, item["source_markdown"])
        if source:
            # Avoid repeating the source H2 under the report H3.
            lines += [line for line in source.splitlines()[1:]] + [""]
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("findings_dir", type=Path)
    parser.add_argument("--index", type=Path)
    parser.add_argument("--output", "-o", type=Path, required=True)
    parser.add_argument("--scan-dir", type=Path)
    parser.add_argument("--include-candidates", action="store_true")
    parser.add_argument("--incomplete", action="store_true", help="mark assessment coverage partial and suppress score")
    args = parser.parse_args()
    index_path = args.index or args.findings_dir / "findings-index.json"
    document = json.loads(index_path.read_text(encoding="utf-8"))
    validated = [x for x in document["findings"] if x["validation_status"] == "validated"]
    pending = [x for x in document["findings"] if x["validation_status"] in {"candidate", "needs_dynamic"}]
    informational = [x for x in document["findings"] if x["validation_status"] == "informational"]
    rejected = [x for x in document["findings"] if x["validation_status"] == "rejected"]
    counts = Counter(x["severity"] for x in validated)

    if validated and not args.incomplete:
        weighted = sum(WEIGHTS[x["severity"]] for x in validated) / len(validated)
        security_score = max(0, round(100 - sum(PENALTIES[x["severity"]] for x in validated)))
        score_text, grade_text = f"{security_score}/100", grade(security_score)
        overall = risk_label(weighted)
        weighted_text = f"{weighted:.1f}/10.0"
    else:
        score_text = grade_text = overall = weighted_text = "N/A"

    lines = ["# Android Application Security Assessment Report", "",
             f"**Generated**: {datetime.now().astimezone().isoformat(timespec='seconds')}",
             "**Methodology**: OWASP MASVS v2.1.0 / MASTG", "",
             "## Executive Summary", "",
             f"**Assessment Coverage**: {'PARTIAL' if args.incomplete else 'COMPLETE STATIC PIPELINE'}",
             f"**Security Score**: {score_text} (Grade {grade_text})",
             f"**Overall Risk Level**: {overall} ({weighted_text})", "",
             "Only independently validated findings affect the score. Scanner candidates and observations are reported separately. Partial scans never receive a score.", "",
             "| Category | Count |", "|---|---:|",
             f"| Validated findings | {len(validated)} |",
             f"| Candidates requiring review/dynamic confirmation | {len(pending)} |",
             f"| Informational observations | {len(informational)} |",
             f"| Rejected | {len(rejected)} |", "",
             "| Validated severity | Count |", "|---|---:|"]
    lines += [f"| {severity} | {counts[severity]} |" for severity in ("Critical", "High", "Medium", "Low", "Info")]
    lines += ["", "> The score is a triage heuristic, not proof of security. It is N/A when no finding has survived validation.", ""]
    lines += render_group("Validated Findings", validated, args.findings_dir)
    if args.include_candidates:
        lines += render_group("Candidates Requiring Validation", pending, args.findings_dir)
        lines += render_group("Informational Observations", informational, args.findings_dir)
    else:
        lines += ["## Candidate Summary", "", f"{len(pending)} candidate(s) require independent validation; use `--include-candidates` to embed them.", ""]

    if args.scan_dir:
        coverage = args.scan_dir / "decompilation-coverage.md"
        if coverage.is_file():
            coverage_text = coverage.read_text(encoding="utf-8", errors="replace")
            coverage_lines = coverage_text.splitlines()
            if coverage_lines and coverage_lines[0] == "# Decompilation Coverage":
                coverage_text = "\n".join(coverage_lines[2:])
            lines += ["## Decompilation Coverage", "", coverage_text, ""]
        for heading, filename in (("Security Mechanisms / Protections Detected", "protection-map.md"),
                                  ("Frida Target Candidates", "frida-targets.md"),
                                  ("Attack Chains and Hypotheses", "attack-chains.md")):
            path = args.scan_dir / filename
            if path.is_file():
                lines += [f"## {heading}", "", path.read_text(encoding="utf-8", errors="replace"), ""]
        if (args.scan_dir / "supplementary-analyzers.md").is_file():
            lines += ["## Supplementary Analyzer Output", "",
                      "External tool results are raw review material and are not validated findings.", "",
                      (args.scan_dir / "supplementary-analyzers.md").read_text(encoding="utf-8", errors="replace"), ""]
        lines += ["## Machine-Readable Artifacts", "", "- `scan-summary.json`", "- `decompilation-coverage.json`", "- `findings/findings-index.json`", "- `analysis-queue.json`", "- `attack-chains.json`", "- `endpoints.json`", "- `protection-map.json`", "- `frida-targets.json`", ""]

    lines += ["---", "", "## Methodology Note", "",
              "Static scanners produce candidates. Each reportable finding must be re-derived from source or runtime evidence, assigned a canonical confidence class, and mapped to OWASP MASVS v2.1.0 before it can affect risk scoring.", "",
              "## Disclaimer", "", "Use only within an authorized assessment scope.", ""]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines), encoding="utf-8")
    print(f"Report generated: {args.output}")
    print(f"Validated: {len(validated)} | Pending: {len(pending)} | Informational: {len(informational)}")
    print(f"Security Score: {score_text} (Grade {grade_text})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
