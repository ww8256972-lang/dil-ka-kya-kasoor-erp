#!/usr/bin/env python3
"""Summarize machine-readable APT_EVENT lines from a Frida session log."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def summarize(log: Path) -> dict:
    events = []
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        marker = "APT_EVENT "
        if marker not in line:
            continue
        try:
            event = json.loads(line.split(marker, 1)[1])
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("kind") in {"ready", "hit", "error"}:
            events.append(event)
    counts = Counter(event["kind"] for event in events)
    status = "hit_observed" if counts["hit"] else "hook_ready_no_hit" if counts["ready"] else "error" if counts["error"] else "no_structured_events"
    return {"schema_version": "1.0", "status": status, "counts": dict(counts), "events": events,
            "note": "A hook hit proves invocation, not a vulnerability or bypass."}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("log", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    document = summarize(args.log)
    args.output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Frida events: {document['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
