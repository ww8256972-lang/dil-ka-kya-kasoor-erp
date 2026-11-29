#!/usr/bin/env python3
"""Record auditable analyst validation decisions for scanner candidates."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("findings_dir", type=Path)
    parser.add_argument("--id", required=True)
    parser.add_argument("--status", required=True, choices=["validated", "needs_dynamic", "rejected"])
    parser.add_argument("--confidence", required=True, choices=["CONFIRMED", "LIKELY", "NEEDS_DYNAMIC_CONFIRMATION", "INFORMATIONAL"])
    parser.add_argument("--rationale", required=True)
    parser.add_argument("--severity", choices=["Critical", "High", "Medium", "Low", "Info"],
                        help="analyst-reviewed impact severity; defaults to the scanner value")
    parser.add_argument("--maswe", action="append", default=[], help="verified MASWE ID; repeat as needed")
    parser.add_argument("--mastg-test", action="append", default=[], help="verified MASTG atomic test ID; repeat as needed")
    parser.add_argument("--evidence", action="append", default=[], help="source line or runtime artifact reference; repeat as needed")
    args = parser.parse_args()
    if args.status == "validated" and args.confidence not in {"CONFIRMED", "LIKELY"}:
        parser.error("validated decisions require CONFIRMED or LIKELY confidence")
    if args.status == "needs_dynamic" and args.confidence != "NEEDS_DYNAMIC_CONFIRMATION":
        parser.error("needs_dynamic requires NEEDS_DYNAMIC_CONFIRMATION")
    if args.status == "rejected" and args.confidence != "INFORMATIONAL":
        parser.error("rejected requires INFORMATIONAL")
    if len(args.rationale.strip()) < 12:
        parser.error("rationale must explain the independent evidence (minimum 12 characters)")
    if any(not re.fullmatch(r"MASWE-[0-9]{4}", value) for value in args.maswe):
        parser.error("--maswe requires an ID such as MASWE-0026")
    if any(not re.fullmatch(r"MASTG-TEST-[0-9]{4}", value) for value in args.mastg_test):
        parser.error("--mastg-test requires an ID such as MASTG-TEST-0236")

    index_path = args.findings_dir / "findings-index.json"
    if not index_path.is_file():
        parser.error("run normalize-findings.sh before recording validation")
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if index.get("schema_version") != "1.0" or not isinstance(index.get("findings"), list):
        parser.error("findings-index.json is malformed; run normalization again")
    if args.id not in {item["id"] for item in index.get("findings", [])}:
        parser.error(f"unknown finding id: {args.id}")

    path = args.findings_dir / "validation-overrides.json"
    document = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"schema_version": "1.0", "overrides": {}}
    if document.get("schema_version") != "1.0" or not isinstance(document.get("overrides"), dict):
        parser.error("validation-overrides.json is malformed or uses an unsupported schema")
    previous = document["overrides"].get(args.id, {})
    document["overrides"][args.id] = {
        "validation_status": args.status,
        "confidence": args.confidence,
        "rationale": args.rationale.strip(),
        "severity": args.severity or previous.get("severity"),
        "maswe_weaknesses": sorted(set(args.maswe or previous.get("maswe_weaknesses", []))),
        "mastg_tests": sorted(set(args.mastg_test or previous.get("mastg_tests", []))),
        "validation_evidence": sorted(set(args.evidence or previous.get("validation_evidence", []))),
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Recorded {args.status} decision for {args.id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
