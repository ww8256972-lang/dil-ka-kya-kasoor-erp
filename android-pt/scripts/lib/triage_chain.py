#!/usr/bin/env python3
"""Record an explicit analyst decision for a proposed attack chain."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scan_dir", type=Path)
    parser.add_argument("--id", required=True)
    parser.add_argument("--status", required=True,
                        choices=["validated_static", "validated_dynamic", "needs_dynamic", "rejected"])
    parser.add_argument("--rationale", required=True)
    parser.add_argument("--evidence", action="append", default=[],
                        help="source file:line, event file, traffic capture, or PoC; repeat as needed")
    args = parser.parse_args()
    if len(args.rationale.strip()) < 20:
        parser.error("rationale must explain the end-to-end decision (at least 20 characters)")
    if args.status.startswith("validated") and not args.evidence:
        parser.error("validated chains require at least one --evidence reference")
    scan_dir = args.scan_dir.resolve()
    chains_path = scan_dir / "attack-chains.json"
    if not chains_path.is_file():
        parser.error("run assessment_plan.py or a full scan first")
    chains = json.loads(chains_path.read_text(encoding="utf-8"))
    by_id = {chain["id"]: chain for chain in chains.get("chains", [])}
    if args.id not in by_id:
        parser.error(f"unknown chain id: {args.id}")
    if args.status.startswith("validated"):
        index = json.loads((scan_dir / "findings/findings-index.json").read_text(encoding="utf-8"))
        validated_ids = {item["id"] for item in index["findings"]
                         if item.get("validation_status") == "validated"}
        if not set(by_id[args.id]["finding_ids"]) <= validated_ids:
            parser.error("validate each constituent finding before validating the chain")
    override_path = scan_dir / "chain-validation-overrides.json"
    document = json.loads(override_path.read_text(encoding="utf-8")) if override_path.is_file() else {
        "schema_version": "1.0", "overrides": {}}
    document["overrides"][args.id] = {
        "status": args.status,
        "rationale": args.rationale.strip(),
        "evidence": args.evidence,
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    override_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    from assessment_plan import build, write_artifacts
    queue, updated = build(scan_dir)
    write_artifacts(scan_dir, queue, updated)
    print(f"Recorded {args.status} for {args.id}; regenerate the report to include the decision")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
