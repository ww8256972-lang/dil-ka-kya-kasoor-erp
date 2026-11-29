#!/usr/bin/env python3
"""Generate a source-anchored, observation-only Frida hook.

The generated agent logs hook readiness and invocation without collecting method
arguments or intentionally changing return values. Runtime hooks can still destabilize
an app on an incompatible ART/Frida combination; compare with an uninstrumented baseline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


def source_contains_target(path: Path, class_name: str, method: str) -> bool:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".smali":
        return f"L{class_name.replace('.', '/')};" in text and bool(
            re.search(r"(?m)^\.method\s+.*\b" + re.escape(method) + r"\(", text)
        )
    if path.suffix not in {".java", ".kt"}:
        return False
    package = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;?", text)
    if not package or not class_name.startswith(package.group(1) + "."):
        return False
    simple_class = class_name.rsplit(".", 1)[-1].split("$", 1)[0]
    declared_class = re.search(r"\b(?:class|object|interface|enum)\s+" + re.escape(simple_class) + r"\b", text)
    top_level_kotlin = path.suffix == ".kt" and simple_class == path.stem + "Kt"
    if not declared_class and not top_level_kotlin:
        return False
    if path.suffix == ".kt":
        declaration = r"(?m)^\s*(?:(?:public|private|internal|protected|override|suspend|inline|open|final)\s+)*fun\s+(?:[\w<>?.]+\.)?"
    else:
        declaration = r"(?m)^\s*(?:(?:public|private|protected|static|final|synchronized|native|abstract)\s+)*[\w<>\[\].?,]+\s+"
    return bool(re.search(declaration + re.escape(method) + r"\s*\(", text))


def generate(class_name: str, method: str, arg_types: list[str], source: Path) -> str:
    config = json.dumps({"class": class_name, "method": method, "arg_types": arg_types,
                         "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}, ensure_ascii=False)
    return """// Source-anchored observation hook. Does not intentionally alter returns or log arguments.
// Compare with an uninstrumented baseline; some ART/Frida combinations can still crash.
const target = """ + config + """;
function event(kind, detail) {
  console.log('APT_EVENT ' + JSON.stringify({kind, target: target.class,
    method: target.method, detail: detail || ''}));
}
if (!Java.available) {
  event('error', 'Java VM unavailable');
} else {
  Java.perform(function () {
    try {
      let klass;
      try {
        klass = Java.use(target.class);
      } catch (initialError) {
        const matches = [];
        Java.enumerateClassLoadersSync().forEach(function (loader) {
          try { matches.push(Java.ClassFactory.get(loader).use(target.class)); }
          catch (_) { /* target is not visible to this loader */ }
        });
        if (matches.length !== 1) {
          throw new Error('class loader resolution found ' + matches.length +
            ' matches; review dynamic loading before hooking');
        }
        klass = matches[0];
      }
      const method = klass[target.method];
      if (!method) throw new Error('method unavailable in loaded class');
      const matches = method.overloads.filter(function (item) {
        const types = item.argumentTypes.map(function (type) { return type.className; });
        return target.arg_types.length === 0 ||
          JSON.stringify(types) === JSON.stringify(target.arg_types);
      });
      if (matches.length !== 1) {
        throw new Error('ambiguous or missing overload: ' + matches.length +
          ' matches; specify exact --arg-type values from runtime reflection');
      }
      const original = matches[0];
      original.implementation = function () {
        event('hit', 'method invoked');
        return original.apply(this, arguments);
      };
      event('ready', 'hook installed');
    } catch (error) {
      event('error', String(error));
    }
  });
}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--class", dest="class_name", required=True)
    parser.add_argument("--method", required=True)
    parser.add_argument("--arg-type", action="append", default=[], help="exact Frida argument type; repeat in order")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.source.is_file() or not source_contains_target(args.source, args.class_name, args.method):
        parser.error("class/method not found together in the supplied source; review the decompiled code")
    if not re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", args.class_name):
        parser.error("invalid Java class name")
    if not re.fullmatch(r"[A-Za-z_$][\w$]*", args.method):
        parser.error("invalid Java method name")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(generate(args.class_name, args.method, args.arg_type, args.source) + "\n", encoding="utf-8")
    print(f"Observation hook written: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
