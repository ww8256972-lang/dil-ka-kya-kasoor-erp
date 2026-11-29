#!/usr/bin/env python3
"""Build review tasks and cautious attack-chain hypotheses from scan artifacts.

This module does not validate vulnerabilities. A shared source file is useful for
prioritising a manual review, but it is never proof of a reachable exploit chain.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

LOCATION = re.compile(r"^(?P<path>.+?\.(?:java|kt|smali|xml|js|json)):(?P<line>\d+):(?P<text>.*)$")
FILE_ONLY = re.compile(r"^(?P<path>.+?\.(?:java|kt|smali|xml|js|json))$")
PACKAGE = re.compile(r"^\s*package\s+([A-Za-z_$][\w$.]*)\s*;?", re.M)
JAVA_METHOD = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?:throws\s+[\w.,\s]+)?\s*\{?\s*$"
)
KOTLIN_METHOD = re.compile(r"\bfun\s+(?:[\w<>?.]+\.)?([A-Za-z_$][\w$]*)\s*\(")

CHAIN_RULES = (
    (
        "untrusted-webview-bridge",
        ("WebView Loads Intent-Controlled URL", "WebView HTML Injection Surface"),
        ("JavaScript Interface in WebView",),
        "Input controllato potrebbe raggiungere una WebView con bridge JavaScript.",
        "Dimostrare che l'input raggiunge la stessa istanza WebView e che il bridge espone operazioni sensibili.",
    ),
    (
        "untrusted-webview-file-access",
        ("WebView Loads Intent-Controlled URL", "WebView HTML Injection Surface"),
        ("WebView Universal File Access", "WebView File Access from File URLs"),
        "Input controllato potrebbe essere eseguito in una WebView con accesso esteso ai file.",
        "Verificare schema dell'URL, impostazioni effettive e possibilità di leggere dati utili.",
    ),
    (
        "provider-query-injection",
        ("Custom Content Provider Surface",),
        ("SQL Injection in Content Provider", "Potential SQL Injection in Raw Query"),
        "Un ContentProvider potrebbe esporre una query costruita con input non fidato.",
        "Verificare esportazione, permessi, percorso URI, parametro controllabile e query raggiunta.",
    ),
    (
        "untrusted-webview-tls",
        ("WebView Loads Intent-Controlled URL", "WebView HTML Injection Surface"),
        ("WebView SSL Error Override",),
        "Contenuto WebView controllabile potrebbe essere caricato anche con errori TLS.",
        "Verificare che l'override proceda davvero, che riguardi la stessa WebView e quale dato sia esposto.",
    ),
    (
        "html-input-javascript",
        ("WebView HTML Injection Surface",),
        ("JavaScript Enabled in WebView",),
        "HTML potenzialmente non fidato potrebbe essere interpretato con JavaScript abilitato.",
        "Dimostrare origine controllabile dell'HTML, assenza di encoding e uso della stessa WebView.",
    ),
    (
        "webview-javascript-file-access",
        ("JavaScript Enabled in WebView",),
        ("WebView Universal File Access", "WebView File Access from File URLs"),
        "Una WebView con JavaScript potrebbe disporre di accesso esteso ai file locali.",
        "Dimostrare che contenuto non fidato viene eseguito nella stessa WebView e può leggere dati sensibili.",
    ),
)


def source_path(raw: str, scan_dir: Path) -> Path | None:
    candidate = Path(raw)
    if candidate.is_file():
        return candidate.resolve()
    if not candidate.is_absolute():
        for root in (scan_dir, scan_dir.parent, scan_dir / "decompiled"):
            resolved = root / candidate
            if resolved.is_file():
                return resolved.resolve()
    return None


def context(path: Path, line: int) -> tuple[str, str]:
    if path.suffix not in {".java", ".kt", ".smali"}:
        return "", ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not 1 <= line <= len(lines):
        return "", ""
    if path.suffix == ".smali":
        klass = next((m.group(1).replace("/", ".") for text in lines[:20]
                      if (m := re.search(r"^\.class .* L([^;]+);", text))), "")
        method = next((text.strip() for text in reversed(lines[:line]) if text.startswith(".method ")), "")
        return klass, method
    header = "\n".join(lines[: min(50, len(lines))])
    match = PACKAGE.search(header)
    klass = f"{match.group(1)}.{path.stem}" if match else ""
    method = ""
    for text in reversed(lines[max(0, line - 100):line]):
        if path.suffix == ".kt":
            match = KOTLIN_METHOD.search(text)
        else:
            match = JAVA_METHOD.search(text)
        if match and match.group(1) not in {"if", "for", "while", "switch", "catch", "return"}:
            method = match.group(1)
            break
    return klass, method


def locations(item: dict, scan_dir: Path) -> list[dict]:
    found = []
    for raw in item.get("evidence", "").splitlines():
        match = LOCATION.match(raw.strip()) or FILE_ONLY.match(raw.strip().removeprefix("- "))
        if not match:
            continue
        path = source_path(match.group("path"), scan_dir)
        if path is None or not path.is_relative_to((scan_dir / "decompiled").resolve()):
            continue
        line = int(match.group("line")) if "line" in match.groupdict() else 0
        klass, method = context(path, line or 1)
        try:
            display = path.relative_to(scan_dir.resolve()).as_posix()
        except ValueError:
            display = str(path)
        location = {"file": display, "line": line, "class_hint": klass,
                    "method_hint": method, "method_verified": False}
        if location not in found:
            found.append(location)
    if not found:
        manifests = sorted((scan_dir / "decompiled").glob("apktool-*/AndroidManifest.xml"))
        manifests += sorted((scan_dir / "decompiled").glob("jadx-*/resources/AndroidManifest.xml"))
        for raw in item.get("evidence", "").splitlines():
            match = re.match(r"^\s*(\d+):\s*(\S.*)$", raw)
            if not match:
                continue
            number = int(match.group(1))
            snippet = match.group(2).strip()
            for manifest in manifests:
                manifest_lines = manifest.read_text(encoding="utf-8", errors="replace").splitlines()
                if not 1 <= number <= len(manifest_lines) or snippet != manifest_lines[number - 1].strip():
                    continue
                location = {"file": manifest.relative_to(scan_dir).as_posix(), "line": number,
                            "class_hint": "", "method_hint": "", "method_verified": False}
                if location not in found:
                    found.append(location)
                break
    return found


def review_priority(item: dict) -> int:
    severity = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}
    score = severity.get(item.get("severity"), 1)
    if item.get("validation_status") == "needs_dynamic":
        score += 1
    if any(word in item.get("title", "").lower() for word in
           ("intent", "webview", "provider", "biometric", "authentication")):
        score += 1
    return score


def manifest_components(scan_dir: Path) -> dict[str, dict]:
    manifests = sorted((scan_dir / "decompiled").glob("apktool-*/AndroidManifest.xml"))
    manifests += sorted((scan_dir / "decompiled").glob("jadx-*/resources/AndroidManifest.xml"))
    for path in manifests:
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            continue
        package = root.get("package", "")
        android = "{http://schemas.android.com/apk/res/android}"
        application = root.find("application")
        inherited_permission = application.get(android + "permission") if application is not None else None
        output = {}
        for kind in ("activity", "activity-alias", "provider", "service", "receiver"):
            for element in root.iter(kind):
                name = element.get(android + "name", "")
                if not name:
                    continue
                if name.startswith("."):
                    name = package + name
                elif "." not in name:
                    name = package + "." + name
                explicit = element.get(android + "exported")
                exported = explicit == "true" if explicit is not None else element.find("intent-filter") is not None
                permission = element.get(android + "permission")
                read_permission = element.get(android + "readPermission")
                write_permission = element.get(android + "writePermission")
                permissions = [permission, read_permission, write_permission]
                if not any(permissions) and inherited_permission:
                    permissions.append(inherited_permission)
                    permission = inherited_permission
                output[name] = {"kind": kind, "exported": exported,
                                "exported_explicit": explicit is not None,
                                "permission": permission or "",
                                "read_permission": read_permission or "",
                                "write_permission": write_permission or "",
                                "permissions": sorted({value for value in permissions if value})}
        return output
    return {}


def direct_source_calls(entry: dict, sink: dict, scan_dir: Path) -> list[dict]:
    """Find a narrow static edge: entry code names the sink class and method."""
    edges = []
    for origin in entry["source_locations"]:
        origin_path = scan_dir / origin["file"]
        if not origin_path.is_file() or origin_path.suffix not in {".java", ".kt"}:
            continue
        text = "\n".join(line for line in origin_path.read_text(encoding="utf-8", errors="replace").splitlines()
                         if not line.lstrip().startswith("import "))
        for destination in sink["source_locations"]:
            klass = destination["class_hint"].rsplit(".", 1)[-1]
            method = destination["method_hint"]
            if not klass or not method or origin["file"] == destination["file"]:
                continue
            if not re.search(r"\b" + re.escape(klass) + r"\b", text):
                continue
            if not re.search(r"\b" + re.escape(method) + r"\s*\(", text):
                continue
            edge = {"from_file": origin["file"], "to_file": destination["file"],
                    "class_hint": destination["class_hint"], "method_hint": method,
                    "verified_call_chain": False}
            if edge not in edges:
                edges.append(edge)
    return edges


def strategic_reviews(scan_dir: Path, components: dict[str, dict]) -> list[dict]:
    reviews = []
    source_roots = sorted((scan_dir / "decompiled").glob("jadx-*/sources"))
    for klass, details in sorted(components.items()):
        if not details["exported"]:
            continue
        source = ""
        for root in source_roots:
            for suffix in (".java", ".kt"):
                path = root / (klass.replace(".", "/") + suffix)
                if path.is_file():
                    source = path.relative_to(scan_dir).as_posix()
                    break
            if source:
                break
        reviews.append({"kind": "exported_component", "component": klass,
                        "component_type": details["kind"], "permissions": details["permissions"],
                        "source_file": source,
                        "questions": ["Quale input può controllare un'altra app?",
                                      "Quali controlli di identità e autorizzazione proteggono l'operazione?",
                                      "Quali dati, URI o funzionalità sensibili diventano raggiungibili?"]})
    package = ""
    targets = scan_dir / "frida-targets.json"
    if targets.is_file():
        package = json.loads(targets.read_text(encoding="utf-8")).get("app_package", "")
    auth_files = []
    if package:
        for root in source_roots:
            app_root = root / package.replace(".", "/")
            if app_root.is_dir():
                auth_files.extend(path.relative_to(scan_dir).as_posix() for path in app_root.rglob("*.java")
                                  if re.search(r"auth|login|session|token|account", path.stem, re.I))
    if auth_files:
        reviews.append({"kind": "authentication_and_authorization", "source_files": sorted(set(auth_files))[:25],
                        "questions": ["Seguire emissione, conservazione, rinnovo e revoca delle credenziali.",
                                      "Verificare se decisioni locali proteggono operazioni che il backend dovrebbe autorizzare.",
                                      "Cercare flussi alternativi e controlli mancanti su ogni entry point."]})
    info = scan_dir / "decompiled/app-info.txt"
    if info.is_file():
        match = re.search(r"(?m)^Framework: (.+)$", info.read_text(encoding="utf-8", errors="replace"))
        if match and match.group(1) != "native":
            reviews.append({"kind": "framework_code_gap", "framework": match.group(1),
                            "questions": ["Analizzare il codice applicativo nel formato del framework, non solo il bridge Java.",
                                          "Indicare quali flussi non sono ricostruibili con gli strumenti disponibili."]})
    return reviews


def build(scan_dir: Path) -> tuple[dict, dict]:
    index = json.loads((scan_dir / "findings" / "findings-index.json").read_text(encoding="utf-8"))
    tasks = []
    for item in index["findings"]:
        if item["validation_status"] in {"informational", "rejected"}:
            continue
        tasks.append({
            "finding_id": item["id"], "title": item["title"],
            "severity": item["severity"], "validation_status": item["validation_status"],
            "masvs_controls": item["masvs_controls"], "priority": review_priority(item),
            "source_locations": locations(item, scan_dir),
            "review_checks": ["Controllare il codice originale e il metodo chiamante.",
                              "Cercare controlli, permessi e condizioni che smentiscono l'ipotesi.",
                              "Definire la prova minima e registrare l'esito con triage-finding.sh."],
        })
    tasks.sort(key=lambda item: (-item["priority"], item["finding_id"]))
    components = manifest_components(scan_dir)
    for task in tasks:
        task["manifest_components"] = {loc["class_hint"]: components[loc["class_hint"]]
                                       for loc in task["source_locations"] if loc["class_hint"] in components}
    queue = {"schema_version": "1.0", "scan_dir": str(scan_dir), "task_count": len(tasks),
             "tasks": tasks, "strategic_reviews": strategic_reviews(scan_dir, components),
             "notice": "Classi e metodi sono indizi statici, non firme runtime verificate."}

    chains = []
    seen = set()
    for key, entry_titles, sink_titles, hypothesis, missing_proof in CHAIN_RULES:
        entries = [task for task in tasks if task["title"] in entry_titles]
        sinks = [task for task in tasks if task["title"] in sink_titles]
        for entry in entries:
            for sink in sinks:
                shared = sorted({loc["file"] for loc in entry["source_locations"]} &
                                {loc["file"] for loc in sink["source_locations"]})
                edges = direct_source_calls(entry, sink, scan_dir) if key == "provider-query-injection" else []
                if not shared and not edges:
                    continue
                identity = (key, entry["finding_id"], sink["finding_id"])
                if identity in seen:
                    continue
                seen.add(identity)
                entry_points = {klass: details for klass, details in entry["manifest_components"].items()
                                if any((loc["file"] in shared or
                                        any(edge["from_file"] == loc["file"] for edge in edges)) and loc["class_hint"] == klass
                                       for loc in entry["source_locations"])}
                chain_id = "CHAIN-" + hashlib.sha256("|".join(identity).encode()).hexdigest()[:12].upper()
                chains.append({
                    "id": chain_id, "kind": key,
                    "validation_status": "hypothesis",
                    "validation_rationale": "",
                    "validation_evidence": [],
                    "finding_ids": [entry["finding_id"], sink["finding_id"]],
                    "shared_source_files": shared,
                    "direct_call_hints": edges,
                    "entry_point_components": entry_points,
                    "external_entry_observed": any(details["exported"] and not
                                                   (details["permission"] or
                                                    (details["read_permission"] if key == "provider-query-injection" else details["permissions"]))
                                                   for details in entry_points.values()),
                    "hypothesis": hypothesis,
                    "missing_proof": missing_proof,
                    "impact_verified": False,
                })
    overrides_path = scan_dir / "chain-validation-overrides.json"
    if overrides_path.is_file():
        overrides = json.loads(overrides_path.read_text(encoding="utf-8"))
        by_id = {chain["id"]: chain for chain in chains}
        validated_ids = {item["id"] for item in index["findings"] if item["validation_status"] == "validated"}
        for chain_id, decision in overrides.get("overrides", {}).items():
            if chain_id not in by_id:
                continue  # Preserve decisions from older scans without asserting they still apply.
            chain = by_id[chain_id]
            if not isinstance(decision, dict) or decision.get("status") not in {
                "validated_static", "validated_dynamic", "needs_dynamic", "rejected"
            } or len(str(decision.get("rationale", "")).strip()) < 20:
                chain["validation_blocker"] = "Malformed chain validation decision."
                continue
            if decision["status"].startswith("validated") and (
                not isinstance(decision.get("evidence"), list) or not decision["evidence"]
            ):
                chain["validation_blocker"] = "Validated chains require evidence references."
                continue
            if decision["status"].startswith("validated") and not set(chain["finding_ids"]) <= validated_ids:
                chain["validation_blocker"] = "Validate each constituent finding before validating the chain."
                continue
            chain["validation_status"] = decision["status"]
            chain["validation_rationale"] = decision["rationale"]
            chain["validation_evidence"] = decision.get("evidence", [])
            chain["impact_verified"] = decision["status"] == "validated_dynamic"
    chain_document = {"schema_version": "1.0", "chain_count": len(chains), "chains": chains,
                      "notice": "La presenza nello stesso file non dimostra un flusso sfruttabile."}
    return queue, chain_document


def write_artifacts(scan_dir: Path, queue: dict, chains: dict) -> None:
    for filename, document in (("analysis-queue.json", queue), ("attack-chains.json", chains)):
        (scan_dir / filename).write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    lines = ["# Analisi assistita", "", f"Candidati da verificare: {queue['task_count']}",
             f"Superfici da esplorare oltre le regole: {len(queue['strategic_reviews'])}",
             f"Catene da verificare: {chains['chain_count']}", "",
             "Le catene sono ipotesi: il file condiviso non prova raggiungibilità né impatto.", ""]
    for chain in chains["chains"]:
        lines += [f"## {chain['id']}: {chain['hypothesis']}", "",
                  f"- Stato: {chain['validation_status']}",
                  f"- Finding: {', '.join(chain['finding_ids'])}",
                  f"- File condivisi: {', '.join(chain['shared_source_files'])}",
                  f"- Indizi di chiamata tra file: {len(chain['direct_call_hints'])}",
                  f"- Entrata esterna osservata: {chain['external_entry_observed']}",
                  f"- Componenti d'entrata: {', '.join(chain['entry_point_components']) or 'non determinati'}",
                  f"- Prova mancante: {chain['missing_proof']}",
                  f"- Motivazione della validazione: {chain['validation_rationale'] or 'da registrare'}",
                  f"- Evidenze di validazione: {', '.join(chain['validation_evidence']) or 'nessuna'}",
                  f"- Blocco della validazione: {chain.get('validation_blocker', 'nessuno')}", ""]
    (scan_dir / "attack-chains.md").write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("scan_dir", type=Path)
    args = parser.parse_args()
    scan_dir = args.scan_dir.resolve()
    queue, chains = build(scan_dir)
    write_artifacts(scan_dir, queue, chains)
    print(f"Review tasks: {queue['task_count']} | chain hypotheses: {chains['chain_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
