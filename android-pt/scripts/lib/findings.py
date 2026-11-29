#!/usr/bin/env python3
"""Normalize Android PT Markdown findings into a conservative JSON model."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITIES = {"critical", "high", "medium", "low", "info"}
CONFIDENCES = {
    "CONFIRMED",
    "LIKELY",
    "NEEDS_DYNAMIC_CONFIRMATION",
    "INFORMATIONAL",
}
STATUSES = {"validated", "candidate", "needs_dynamic", "informational", "rejected"}


def field(text: str, name: str) -> str:
    match = re.search(rf"^\*\*{re.escape(name)}\*\*:\s*(.+?)\s*$", text, re.I | re.M)
    return match.group(1).strip() if match else ""


def canonical_confidence(raw: str, status_text: str, finding_type: str) -> tuple[str, str]:
    token = re.sub(r"[\s-]+", "_", raw.strip().upper())
    status_lower = status_text.lower()
    type_lower = finding_type.lower()

    if "false positive" in status_lower or "rejected" in status_lower:
        return "INFORMATIONAL", "rejected"
    # Scanner-authored confidence is evidence metadata, not an independent
    # validation decision. Even unambiguous static facts and active-probe output
    # must be promoted through validation-overrides.json with a rationale. This
    # also avoids substring mistakes such as treating "Not confirmed" as proof.
    if token in {"CONFIRMED", "LIKELY"}:
        return token, "candidate"
    if token in {"NEEDS_DYNAMIC_CONFIRMATION", "NEEDS_DYNAMIC"}:
        return "NEEDS_DYNAMIC_CONFIRMATION", "needs_dynamic"
    if token == "INFORMATIONAL":
        return "INFORMATIONAL", "informational"
    if type_lower != "finding" or "observation" in status_lower or "informational" in status_lower:
        return "INFORMATIONAL", "informational"

    # HIGH/MEDIUM/LOW are legacy scanner certainty labels, not independently
    # validated confidence classes. Preserve them as candidates, never findings.
    return "NEEDS_DYNAMIC_CONFIRMATION", "candidate"


def sections(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    matches = list(re.finditer(r"^##\s+.+$", text, re.M))
    if not matches:
        return []
    return [text[m.start() : matches[i + 1].start() if i + 1 < len(matches) else len(text)].strip()
            for i, m in enumerate(matches)]


def fingerprint_for(title: str, masvs: list[str], evidence: str, *, strip_lines: bool) -> str:
    stable = re.sub(r"(?m)^.*?/(jadx-output|apktool-output)/", r"\1/", evidence)
    if strip_lines:
        stable = re.sub(r"(\.(?:java|kt|smali|xml|js|json)):\d+:", r"\1:", stable)
    material = "\0".join([title.lower(), ",".join(masvs), stable.lower()])
    return hashlib.sha256(material.encode()).hexdigest()[:20]


@dataclass
class Finding:
    schema_version: str
    id: str
    fingerprint: str
    title: str
    type: str
    severity: str
    confidence: str
    validation_status: str
    legacy_confidence: str
    status_text: str
    exploitability: str
    risk_score: str
    masvs_controls: list[str]
    maswe_weaknesses: list[str]
    mastg_tests: list[str]
    evidence: str
    source_markdown: str
    scanner: str
    duplicate_sources: list[str]
    validation_rationale: str
    validation_evidence: list[str]


def parse_section(section: str, source: str) -> Finding:
    title_match = re.search(r"^##\s+(.+?)\s*$", section, re.M)
    title = title_match.group(1).strip() if title_match else Path(source).stem
    finding_type = field(section, "Type") or "Finding"
    severity = (field(section, "Severity") or "Info").lower()
    if severity not in SEVERITIES:
        severity = "info"
    legacy_confidence = field(section, "Confidence")
    status_text = field(section, "Status")
    confidence, validation_status = canonical_confidence(legacy_confidence, status_text, finding_type)
    masvs = sorted(set(re.findall(r"MASVS-[A-Z]+-[0-9]+", section)))
    maswe = sorted(set(re.findall(r"MASWE-[0-9]{4}", section)))
    mastg = sorted(set(re.findall(r"MASTG-TEST-[0-9]{4}", section)))
    evidence_match = re.search(r"^###\s+Evidence\s*$\n(.*?)(?=^###\s+|\Z)", section, re.M | re.S | re.I)
    evidence = evidence_match.group(1).strip() if evidence_match else ""
    scanner = Path(source.split("#", 1)[0]).stem
    fingerprint = fingerprint_for(title, masvs, evidence, strip_lines=True)
    return Finding(
        schema_version="1.0",
        id=f"APT-{fingerprint[:12].upper()}",
        fingerprint=fingerprint,
        title=title,
        type=finding_type,
        severity=severity.capitalize(),
        confidence=confidence,
        validation_status=validation_status,
        legacy_confidence=legacy_confidence,
        status_text=status_text or "Unspecified",
        exploitability=field(section, "Exploitability"),
        risk_score=field(section, "Risk Score"),
        masvs_controls=masvs,
        maswe_weaknesses=maswe,
        mastg_tests=mastg,
        evidence=evidence,
        source_markdown=source,
        scanner=scanner,
        duplicate_sources=[],
        validation_rationale="",
        validation_evidence=[],
    )


def normalize(findings_dir: Path) -> dict:
    records: dict[str, Finding] = {}
    legacy_ids: dict[str, str] = {}
    for path in sorted(findings_dir.glob("*.md")):
        document_sections = sections(path)
        for number, section in enumerate(document_sections, 1):
            source = path.name if len(document_sections) == 1 else f"{path.name}#section-{number:03d}"
            record = parse_section(section, source)
            legacy = fingerprint_for(record.title, record.masvs_controls, record.evidence, strip_lines=False)
            legacy_ids[f"APT-{legacy[:12].upper()}"] = record.id
            if record.fingerprint in records:
                records[record.fingerprint].duplicate_sources.append(source)
            else:
                records[record.fingerprint] = record

    findings = [asdict(record) for record in records.values()]
    overrides_path = findings_dir / "validation-overrides.json"
    if overrides_path.is_file():
        overrides = json.loads(overrides_path.read_text(encoding="utf-8"))
        if overrides.get("schema_version") != "1.0" or not isinstance(overrides.get("overrides"), dict):
            raise ValueError("validation-overrides.json is malformed or uses an unsupported schema")
        by_id = {item["id"]: item for item in findings}
        for finding_id, override in overrides.get("overrides", {}).items():
            resolved_id = finding_id if finding_id in by_id else legacy_ids.get(finding_id, "")
            if resolved_id not in by_id:
                raise ValueError(
                    f"validation override references unknown finding {finding_id}; "
                    "remove or re-triage the stale decision"
                )
            if not isinstance(override, dict):
                raise ValueError(f"override for {finding_id} must be an object")
            required = {"validation_status", "confidence", "rationale"}
            missing = sorted(required - set(override))
            if missing:
                raise ValueError(f"override for {finding_id} is missing: {', '.join(missing)}")
            item = by_id[resolved_id]
            item["validation_status"] = override["validation_status"]
            item["confidence"] = override["confidence"]
            item["validation_rationale"] = str(override["rationale"]).strip()
            item["validation_evidence"] = sorted(set(override.get("validation_evidence", [])))
            if override.get("severity"):
                item["severity"] = str(override["severity"])
            item["maswe_weaknesses"] = sorted(set(override.get("maswe_weaknesses", item["maswe_weaknesses"])))
            item["mastg_tests"] = sorted(set(override.get("mastg_tests", item["mastg_tests"])))
    counts = {status: sum(item["validation_status"] == status for item in findings) for status in sorted(STATUSES)}
    counts["total"] = len(findings)
    counts["validated"] = sum(item["validation_status"] == "validated" for item in findings)
    return {"schema_version": "1.0", "counts": counts, "findings": findings}


def validate(document: dict) -> list[str]:
    errors: list[str] = []
    if document.get("schema_version") != "1.0" or not isinstance(document.get("findings"), list):
        return ["unsupported or malformed findings document"]
    findings = document["findings"]
    ids: set[str] = set()
    fingerprints: set[str] = set()
    for index, item in enumerate(findings):
        prefix = f"findings[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object")
            continue
        if str(item.get("severity", "")).lower() not in SEVERITIES:
            errors.append(f"{prefix}.severity is invalid")
        if item.get("confidence") not in CONFIDENCES:
            errors.append(f"{prefix}.confidence is invalid")
        if item.get("validation_status") not in STATUSES:
            errors.append(f"{prefix}.validation_status is invalid")
        if not item.get("id") or not item.get("fingerprint") or not item.get("title"):
            errors.append(f"{prefix} is missing identity fields")
        if item.get("id") in ids:
            errors.append(f"{prefix}.id is duplicated")
        if item.get("fingerprint") in fingerprints:
            errors.append(f"{prefix}.fingerprint is duplicated")
        ids.add(item.get("id"))
        fingerprints.add(item.get("fingerprint"))
        if item.get("validation_status") == "validated" and item.get("confidence") not in {"CONFIRMED", "LIKELY"}:
            errors.append(f"{prefix} validated records require CONFIRMED or LIKELY confidence")
        if item.get("validation_status") == "validated" and len(str(item.get("validation_rationale", "")).strip()) < 12:
            errors.append(f"{prefix} validated records require an independent validation rationale")
        references = item.get("validation_evidence", [])
        if not isinstance(references, list) or any(not isinstance(value, str) or not value.strip() for value in references):
            errors.append(f"{prefix}.validation_evidence contains invalid references")
        for name, pattern in (("maswe_weaknesses", r"MASWE-[0-9]{4}"),
                              ("mastg_tests", r"MASTG-TEST-[0-9]{4}")):
            values = item.get(name, [])
            if not isinstance(values, list) or any(not isinstance(value, str) or not re.fullmatch(pattern, value) for value in values):
                errors.append(f"{prefix}.{name} contains invalid identifiers")
    expected_counts = {
        status: sum(item.get("validation_status") == status for item in findings if isinstance(item, dict))
        for status in sorted(STATUSES)
    }
    expected_counts["total"] = len(findings)
    counts = document.get("counts")
    if not isinstance(counts, dict):
        errors.append("counts must be an object")
    else:
        for name, expected in expected_counts.items():
            if counts.get(name) != expected:
                errors.append(f"counts.{name} is {counts.get(name)!r}, expected {expected}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("findings_dir", type=Path, nargs="?")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--validate", type=Path)
    args = parser.parse_args()
    if args.validate:
        try:
            document = json.loads(args.validate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"unable to read findings document: {exc}", file=sys.stderr)
            return 1
        errors = validate(document)
        if errors:
            print("\n".join(errors), file=sys.stderr)
            return 1
        return 0
    if args.findings_dir is None:
        parser.error("findings_dir is required unless --validate is used")
    if not args.findings_dir.is_dir():
        parser.error(f"directory not found: {args.findings_dir}")
    try:
        document = normalize(args.findings_dir)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"finding normalization failed: {exc}", file=sys.stderr)
        return 1
    errors = validate(document)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    output = args.output or args.findings_dir / "findings-index.json"
    output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Normalized {document['counts']['total']} unique finding candidate(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
