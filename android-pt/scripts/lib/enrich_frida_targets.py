#!/usr/bin/env python3
"""Attach source-linked hook sites to regex-derived Frida target groups."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from assessment_plan import LOCATION, context, source_path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("targets_json", type=Path)
    parser.add_argument("--source-dir", type=Path, required=True)
    args = parser.parse_args()
    document = json.loads(args.targets_json.read_text(encoding="utf-8"))
    source_root = args.source_dir.resolve()
    roots = (Path.cwd(), source_root.parent, source_root)
    for target in document.get("targets", []):
        sites = []
        for raw in target.get("evidence", []):
            match = LOCATION.match(raw.strip())
            if not match:
                continue
            path = next((resolved for root in roots
                         if (resolved := source_path(match.group("path"), root)) is not None), None)
            if path is None or not path.is_relative_to(source_root):
                continue
            line = int(match.group("line"))
            klass, method = context(path, line)
            if not klass or not method:
                continue
            try:
                source = path.relative_to(source_root).as_posix()
            except ValueError:
                source = str(path)
            site = {"source_file": source, "line": line, "class_hint": klass,
                    "enclosing_method_hint": method, "runtime_signature_verified": False}
            if site not in sites:
                sites.append(site)
        target["hook_sites"] = sites
    args.targets_json.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
