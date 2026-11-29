#!/usr/bin/env python3
"""Third-party library inventory from a decompiled APK (MASVS-CODE-3, first half).

MASVS-CODE-3 asks whether the app ships components with known vulnerabilities. Answering it
needs two things: what is in the app and at which version, and whether those versions have
known CVEs. This module does the first, which turns out to be nearly free: Gradle writes one
``META-INF/<group>_<artifact>.version`` file per dependency into the APK, holding the exact
version as its only content. apktool preserves them, so a modern app's dependency list is
sitting in the decompiled output already.

What this does NOT do is correlate the versions with CVEs. That needs a vulnerability
database this project does not ship and cannot keep current, so the inventory is reported as
an inventory: a precise list an analyst or an LLM can check against an advisory source. The
finding says that explicitly rather than implying the versions were screened.

Two honest limits, both measured:

* Apps built before the AndroidX version-marker convention produce nothing. PIVAA yields 0
  markers while InsecureShop yields 41 and AndroGoat 44, so an empty inventory means "no
  markers", never "no dependencies".
* A marker records the version Gradle resolved, not whether that code is reachable. A library
  present and never called is still inventoried, and that is the correct behaviour for a
  supply-chain question.

Output is the tab-separated record contract in ``finding_record``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from finding_record import Record

#: `androidx.appcompat_appcompat-resources.version` -> group `androidx.appcompat`,
#: artifact `appcompat-resources`: the first underscore separates a dotted group from the
#: artifact. Older AGP versions instead wrote the artifact alone with dashes turned into
#: underscores (`kotlinx_coroutines_android.version`), which has no group to recover. Both
#: shapes are kept: dropping the second silently lost real libraries from the inventory.
QUALIFIED_MARKER = re.compile(r"^(?P<group>[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)_(?P<artifact>[A-Za-z0-9.\-]+)\.version$")
UNQUALIFIED_MARKER = re.compile(r"^(?P<artifact>[A-Za-z0-9._\-]+)\.version$")
VERSION_VALUE = re.compile(r"^[0-9][0-9A-Za-z.\-+_]{0,63}$")

#: Libraries whose presence changes what else the assessment must cover. Not a vulnerability
#: list: a hit here means "this surface exists, go look at it", and each entry names why.
NOTABLE = {
    "org.webkit": "WebView support library: review it with the WebView findings",
    "androidx.webkit": "WebView support library: review it with the WebView findings",
    "com.squareup.okhttp3": "HTTP client: the pinning configuration lives here, not in the manifest",
    "com.squareup.retrofit2": "HTTP client: endpoint surface and converter configuration",
    "io.jsonwebtoken": "JWT handling: check signature verification and algorithm confusion",
    "com.auth0": "JWT handling: check signature verification and algorithm confusion",
    "net.zetetic": "SQLCipher: confirm the passphrase is not hardcoded or derived from a device id",
    "com.google.firebase": "Firebase: correlate with the Firebase scan",
    "com.amazonaws": "AWS SDK: check for embedded credentials and over-broad IAM scope",
    "org.apache.cordova": "Hybrid runtime: the JavaScript bridge is the attack surface",
    "com.facebook.react": "React Native: read references/cross-framework.md before triage",
    "io.flutter": "Flutter: read references/cross-framework.md before triage",
}


def collect(tree: Path) -> tuple[list[dict[str, str]], int]:
    """Return (libraries, count of markers whose contents were not a version)."""
    libraries: dict[tuple[str, str], str] = {}
    unreadable = 0
    for path in sorted(tree.rglob("META-INF/*.version")):
        qualified = QUALIFIED_MARKER.match(path.name)
        unqualified = None if qualified else UNQUALIFIED_MARKER.match(path.name)
        if not qualified and not unqualified:
            unreadable += 1
            continue
        try:
            value = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            unreadable += 1
            continue
        if qualified:
            key = (qualified.group("group"), qualified.group("artifact"))
        else:
            # No group to recover; normalise the underscores the build substituted for dashes.
            key = ("", unqualified.group("artifact").replace("_", "-"))
        if not VERSION_VALUE.match(value):
            # Some AndroidX modules ship a marker holding a Gradle task line instead of the
            # version. The library is still present, so record it with the version unknown
            # rather than dropping it: an absent row would read as an absent dependency.
            unreadable += 1
            libraries.setdefault(key, "")
            continue
        libraries[key] = value
    rows = []
    for (group, artifact), version in sorted(libraries.items()):
        shown_version = version or "version not recorded by the build"
        name = f"{group}:{artifact}" if group else f"{artifact} (group not recorded by the build)"
        rows.append({"group": group, "artifact": artifact, "version": version,
                     "coordinate": f"{name}:{shown_version}" if version else f"{name} -- {shown_version}"})
    return rows, unreadable


def notable_for(libraries: list[dict[str, str]]) -> list[str]:
    hits = []
    for library in libraries:
        for prefix, reason in NOTABLE.items():
            if library["group"] == prefix or library["group"].startswith(prefix + "."):
                hits.append(f"{library['coordinate']} -- {reason}")
                break
    return hits


def audit(libraries: list[dict[str, str]]) -> list[Record]:
    if not libraries:
        return [Record(
            severity="INFO", title="Third-Party Library Inventory Unavailable",
            masvs="MASVS-CODE-3", confidence="INFORMATIONAL",
            exploitability="REMOTE_INTERACTION",
            status="Observation - inventory could not be built, not evidence of no dependencies",
            description=(
                "No Gradle version markers (META-INF/<group>_<artifact>.version) were found in the "
                "decompiled output, so the dependency list and versions could not be read. Apps built "
                "before that convention, and apps whose build strips the markers, produce none. This "
                "is the absence of a signal, not evidence that the app ships no third-party code: "
                "MASVS-CODE-3 remains unassessed and needs the package structure, the native "
                "libraries and any bundled JavaScript reviewed by hand."
            ),
            evidence="No META-INF/*.version markers under the scanned tree",
            remediation=(
                "Assess MASVS-CODE-3 manually: enumerate the shipped packages and native libraries, "
                "identify each library and version, and check them against an advisory source."
            ),
        )]

    listing = "\n".join(library["coordinate"] for library in libraries)
    records = [Record(
        severity="INFO", title="Third-Party Library Inventory",
        masvs="MASVS-CODE-3", confidence="CONFIRMED",
        exploitability="REMOTE_INTERACTION",
        status="Observation - versions are read, NOT screened against advisories",
        description=(
            f"{len(libraries)} third-party libraries were read from the Gradle version markers the "
            f"build wrote into the APK, {sum(1 for x in libraries if x['version'])} of them with an "
            "exact resolved version; the rest ship a marker whose contents are not a version, so the "
            "library is present but its version must be determined another way. These versions have "
            "NOT been checked against any vulnerability database: this project ships no advisory "
            "data and could not keep it current, so what is recorded here is an inventory and "
            "nothing more. To close MASVS-CODE-3, check each coordinate against an advisory source "
            "(the GitHub Advisory Database, OSV, or the vendor's own notes) and record the outcome "
            "with triage-finding.sh. A version marker records what Gradle resolved, not whether that "
            "code is reachable, which is the right basis for a supply-chain question."
        ),
        evidence=listing,
        remediation=(
            "Screen every coordinate against an advisory source, then upgrade the ones with known "
            "vulnerabilities. Keep the inventory in the report so the assessment states which "
            "versions were present when it was performed."
        ),
    )]

    notable = notable_for(libraries)
    if notable:
        records.append(Record(
            severity="INFO", title="Security-Relevant Libraries Present",
            masvs="MASVS-CODE-3", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Observation - these change what the rest of the assessment must cover",
            description=(
                "Libraries whose presence moves a control out of the manifest and into code, or "
                "adds a surface the other scans do not model. Listed so the review covers them; "
                "none of these is a weakness by itself."
            ),
            evidence="\n".join(notable),
            remediation="Review each listed surface as part of the control it affects.",
        ))
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tree", type=Path, help="decompiled directory to search")
    parser.add_argument("--json", type=Path, help="also write the inventory as JSON")
    args = parser.parse_args()

    if not args.tree.is_dir():
        print(f"directory not found: {args.tree}", file=sys.stderr)
        return 1

    libraries, unreadable = collect(args.tree)
    if args.json:
        args.json.write_text(json.dumps({
            "schema_version": "1.0",
            "source": "META-INF/<group>_<artifact>.version markers written by Gradle",
            "screened_against_advisories": False,
            "count": len(libraries),
            "unreadable_markers": unreadable,
            "libraries": libraries,
        }, indent=2) + "\n", encoding="utf-8")

    for record in audit(libraries):
        print(record.to_tsv())
    print(f"library inventory: {len(libraries)} library/libraries read"
          + (f", {unreadable} marker(s) unreadable" if unreadable else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
