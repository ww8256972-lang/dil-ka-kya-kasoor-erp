#!/usr/bin/env python3
"""APK signing scheme and signer certificate audit.

Which signature schemes an APK carries is not visible in its decompiled output, so a
scanner that only reads decompiled sources never reports it. The schemes matter:

* A v1-only (JAR-signed) APK is vulnerable to Janus, CVE-2017-13156, where a DEX file is
  prepended to the APK and the v1 signature still verifies, so an attacker can modify the
  code of an already-installed app without invalidating its signature.
* The signer certificate says whether a release build was signed with the Android debug
  key, with a deprecated signature algorithm, or with a key too short to be trusted.

The APK Signing Block is parsed here directly rather than shelling out, because
``apksigner`` ships with the Android SDK build-tools and is often absent on an analyst's
machine. ``keytool`` comes with the JDK the project already requires, so certificate
details are read through it; ``apksigner``, when present, is used as the authoritative
cross-check.

Output is the tab-separated record contract in ``finding_record``.
"""

from __future__ import annotations

import argparse
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

from finding_record import Record

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
EOCD_SIGNATURE = b"PK\x05\x06"

# ID-value pair identifiers inside the APK Signing Block. Only the ones whose meaning is
# documented are named; anything else is reported as an unrecognised block rather than
# guessed at.
SCHEME_IDS = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
}
KNOWN_NON_SCHEME_IDS = {
    0x42726577: "verity padding",
    0x6DFF800D: "source stamp",
    0x504B4453: "dependency metadata",
}

# Google Play requires an upload/signing key valid through at least 22 October 2033.
PLAY_KEY_VALIDITY_FLOOR = "2033-10-22"
# Janus applies to Android 5.0 through 8.0, i.e. API 21-26.
JANUS_MAX_API = 26


def find_eocd(data: bytes) -> int | None:
    """Offset of the End Of Central Directory record, searching from the end."""
    # The EOCD is at most 22 bytes plus a comment of up to 65535 bytes.
    window = min(len(data), 22 + 65535)
    tail = data[len(data) - window :]
    index = tail.rfind(EOCD_SIGNATURE)
    return None if index < 0 else len(data) - window + index


def signing_block_ids(path: Path) -> tuple[list[int], str]:
    """Return the ID-value pair identifiers in the APK Signing Block, and any note."""
    data = path.read_bytes()
    eocd = find_eocd(data)
    if eocd is None:
        return [], "no ZIP End Of Central Directory record found"
    try:
        central_directory_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    except struct.error:
        return [], "truncated End Of Central Directory record"
    if central_directory_offset < 24 or central_directory_offset > len(data):
        return [], "central directory offset is out of range"

    # The block's trailer is the 24 bytes immediately before the central directory:
    # an 8-byte repeat of the block size followed by the 16-byte magic.
    trailer = data[central_directory_offset - 24 : central_directory_offset]
    if trailer[8:] != APK_SIG_BLOCK_MAGIC:
        return [], "no APK Signing Block (v1 JAR signing only, or unsigned)"
    block_size = struct.unpack_from("<Q", trailer, 0)[0]
    block_start = central_directory_offset - block_size - 8
    if block_start < 0:
        return [], "APK Signing Block size is inconsistent"

    identifiers: list[int] = []
    cursor = block_start + 8  # skip the leading size field
    limit = central_directory_offset - 24
    while cursor < limit:
        if cursor + 12 > limit:
            break
        pair_length = struct.unpack_from("<Q", data, cursor)[0]
        if pair_length < 4 or cursor + 8 + pair_length > central_directory_offset:
            break
        identifiers.append(struct.unpack_from("<I", data, cursor + 8)[0])
        cursor += 8 + pair_length
    return identifiers, ""


def jar_signature_files(path: Path) -> list[str]:
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValueError(f"not a readable ZIP/APK: {exc}") from exc
    return [
        name for name in names
        if name.upper().startswith("META-INF/")
        and name.upper().endswith((".SF", ".RSA", ".DSA", ".EC"))
    ]


def run_tool(command: list[str]) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout + result.stderr


def certificate_facts(path: Path) -> dict[str, str]:
    """Signer certificate fields, read with keytool (JDK, already a project requirement)."""
    keytool = shutil.which("keytool")
    if not keytool:
        return {}
    output = run_tool([keytool, "-printcert", "-jarfile", str(path)])
    if not output.strip():
        return {}
    facts: dict[str, str] = {}
    patterns = {
        "owner": r"^Owner:\s*(.+?)\s*$",
        "issuer": r"^Issuer:\s*(.+?)\s*$",
        "signature_algorithm": r"^Signature algorithm name:\s*(.+?)\s*$",
        "public_key": r"^Subject Public Key Algorithm:\s*(.+?)\s*$",
        "sha256": r"^\s*SHA256:\s*(.+?)\s*$",
        "validity": r"^Valid from:\s*(.+?)\s*$",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, output, re.M)
        if match:
            facts[key] = match.group(1)
    return facts


def apksigner_schemes(path: Path) -> dict[str, bool]:
    """Authoritative scheme verification when apksigner is installed."""
    apksigner = shutil.which("apksigner")
    if not apksigner:
        return {}
    output = run_tool([apksigner, "verify", "--verbose", str(path)])
    schemes: dict[str, bool] = {}
    for match in re.finditer(r"^Verified using (v[0-9.]+) scheme[^:]*:\s*(true|false)\s*$", output, re.M):
        schemes[match.group(1)] = match.group(2) == "true"
    return schemes


def audit_schemes(
    identifiers: list[int], jar_files: list[str], note: str,
    apksigner_result: dict[str, bool], min_sdk: int | None,
) -> list[Record]:
    records: list[Record] = []
    found = {SCHEME_IDS[i] for i in identifiers if i in SCHEME_IDS}
    if apksigner_result:
        # apksigner is authoritative: it verifies signatures rather than spotting blocks.
        found = {name for name, ok in apksigner_result.items() if ok and name != "v1"}
    has_v1 = bool([name for name in jar_files if name.upper().endswith(".SF")])
    if apksigner_result.get("v1") is not None:
        has_v1 = apksigner_result["v1"]
    source = "apksigner" if apksigner_result else "APK Signing Block parse"

    scheme_list = ", ".join(sorted(found)) if found else "none"
    evidence_lines = [
        f"detection source: {source}",
        f"v1 (JAR signing): {'present' if has_v1 else 'absent'}",
        f"APK Signing Block schemes: {scheme_list}",
    ]
    if note:
        evidence_lines.append(f"note: {note}")
    if jar_files:
        evidence_lines.append("META-INF: " + ", ".join(sorted(jar_files)[:6]))
    unknown = [i for i in identifiers if i not in SCHEME_IDS]
    for identifier in unknown:
        label = KNOWN_NON_SCHEME_IDS.get(identifier, "unrecognised block")
        evidence_lines.append(f"block 0x{identifier:08x}: {label}")
    evidence = "\n".join(evidence_lines)

    if not has_v1 and not found:
        records.append(Record(
            severity="HIGH", title="APK Has No Verifiable Signature",
            masvs="MASVS-RESILIENCE-2", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Suspected (requires manual verification)",
            description=(
                "Neither a v1 JAR signature nor an APK Signing Block was found. Android refuses to "
                "install an unsigned APK, so this usually means the file is not a release artifact: "
                "an intermediate build, a repackaged sample, or an APK whose signature was stripped. "
                "Confirm the provenance of the file before drawing any conclusion from the rest of "
                "the assessment, because an unsigned artifact may not match what users run."
            ),
            evidence=evidence,
            remediation="Re-obtain the APK as distributed and repeat the scan against that artifact.",
        ))
        return records

    if has_v1 and not found:
        janus_scope = (
            f"The manifest declares minSdkVersion {min_sdk}, which is inside the affected range, "
            "so installed copies on those devices can be modified in place."
            if min_sdk is not None and min_sdk <= JANUS_MAX_API
            else (
                f"The manifest declares minSdkVersion {min_sdk}, above the affected range, which "
                "limits the practical impact: state this in the report rather than dropping the finding."
                if min_sdk is not None
                else "Check minSdkVersion to judge how much of the installed base is affected."
            )
        )
        records.append(Record(
            severity="HIGH", title="APK Signed With v1 Scheme Only (Janus)",
            masvs="MASVS-RESILIENCE-2", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Suspected (requires manual verification)",
            description=(
                "The APK carries only a v1 (JAR) signature and no APK Signature Scheme v2 or v3 "
                "block. v1 signing covers individual zip entries rather than the whole file, which "
                "is the basis of Janus (CVE-2017-13156): a DEX file prepended to the APK is executed "
                "while the v1 signature still verifies, so an attacker can replace the code of an "
                "already-installed app without breaking its signature. Android 5.0 through 8.0 "
                f"(API 21-{JANUS_MAX_API}) load the prepended DEX. " + janus_scope
            ),
            evidence=evidence,
            remediation=(
                "Sign with APK Signature Scheme v2 and v3 (apksigner signs with v1+v2+v3 by "
                "default). Where minSdkVersion is 24 or higher, drop v1 entirely with "
                "--v1-signing-enabled false."
            ),
        ))
    elif has_v1 and found:
        records.append(Record(
            severity="INFO", title="APK Retains v1 Signature Alongside v2/v3",
            masvs="MASVS-RESILIENCE-2", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Observation - depends on minSdkVersion",
            description=(
                f"The APK carries both a v1 JAR signature and {scheme_list}. Android 7.0 and later "
                "prefer the stronger scheme, so this is not Janus-exploitable on those devices, but "
                "the v1 signature is what verifies on API below 24. It can only be removed once "
                "minSdkVersion is 24 or higher."
            ),
            evidence=evidence,
            remediation=(
                "Once minSdkVersion is 24 or higher, sign with --v1-signing-enabled false so only "
                "the whole-file schemes apply."
            ),
        ))

    if found and "v3" not in found and "v3.1" not in found:
        records.append(Record(
            severity="LOW", title="No v3 Signature Block (No Key Rotation Support)",
            masvs="MASVS-RESILIENCE-2", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Observation - operational resilience",
            description=(
                f"The APK is signed with {scheme_list} but carries no v3 block. v3 is what allows a "
                "signing key to be rotated with a proof-of-rotation lineage; without it, a "
                "compromised or lost signing key cannot be replaced without breaking the update "
                "path for every installed copy."
            ),
            evidence=evidence,
            remediation="Sign with APK Signature Scheme v3 so the key can be rotated later if needed.",
        ))
    return records


def audit_certificate(facts: dict[str, str], path: Path) -> list[Record]:
    if not facts:
        keytool_missing = shutil.which("keytool") is None
        return [Record(
            severity="INFO", title="Signer Certificate Not Read",
            masvs="MASVS-RESILIENCE-2", confidence="INFORMATIONAL",
            exploitability="LOCAL_PHYSICAL",
            status="Observation - tooling or scheme limitation",
            description=(
                "The signer certificate could not be read. "
                + ("keytool was not found; it ships with the JDK the project already requires."
                   if keytool_missing
                   else "keytool reads v1 JAR certificates; an APK signed only with v2/v3 keeps its "
                        "certificate inside the signing block, which needs apksigner "
                        "(Android SDK build-tools) to print.")
            ),
            evidence=f"{path.name}",
            remediation="Install the missing tool and re-run to review the signing certificate.",
        )]

    records: list[Record] = []
    owner = facts.get("owner", "")
    algorithm = facts.get("signature_algorithm", "")
    public_key = facts.get("public_key", "")
    evidence = "\n".join(f"{key}: {value}" for key, value in sorted(facts.items()))

    if re.search(r"CN=Android Debug", owner, re.I):
        records.append(Record(
            severity="CRITICAL", title="APK Signed With Android Debug Certificate",
            masvs="MASVS-RESILIENCE-2", confidence="CONFIRMED",
            exploitability="REMOTE_NO_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "The signer is the Android debug certificate, whose private key ships with every "
                "Android SDK installation and is identical on every developer machine. Anyone can "
                "produce an APK that the platform treats as the same application: signature-level "
                "permissions, sharedUserId, and any signature check the app performs on itself are "
                "all defeated. Confirm whether this artifact is the one distributed to users."
            ),
            evidence=evidence,
            remediation=(
                "Sign release builds with a private release key, and verify that the build pipeline "
                "cannot fall back to the debug keystore."
            ),
        ))

    if re.search(r"\bMD[25]\b|MD5with", algorithm, re.I):
        records.append(Record(
            severity="HIGH", title="Weak Certificate Signature Algorithm (MD5)",
            masvs="MASVS-CRYPTO-1", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Suspected (requires manual verification)",
            description=(
                f"The signer certificate uses {algorithm}. MD5 is collision-broken in practice, so "
                "the certificate does not reliably bind the key to the identity it names."
            ),
            evidence=evidence,
            remediation="Re-issue the signing certificate with SHA-256 or stronger.",
        ))
    elif re.search(r"SHA1with", algorithm, re.I):
        records.append(Record(
            severity="MEDIUM", title="Deprecated Certificate Signature Algorithm (SHA-1)",
            masvs="MASVS-CRYPTO-1", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Suspected (requires manual verification)",
            description=(
                f"The signer certificate uses {algorithm}. SHA-1 is deprecated for signatures and "
                "has practical collision attacks. For a self-signed app signing certificate the "
                "immediate risk is lower than for a CA-issued one, but it should still be rotated."
            ),
            evidence=evidence,
            remediation="Re-issue the signing certificate with SHA-256 or stronger.",
        ))

    key_bits = re.search(r"(\d+)-bit", public_key)
    if key_bits:
        bits = int(key_bits.group(1))
        is_elliptic = "EC" in public_key.upper()
        if (is_elliptic and bits < 256) or (not is_elliptic and bits < 2048):
            records.append(Record(
                severity="HIGH", title="Signing Key Below Recommended Length",
                masvs="MASVS-CRYPTO-2", confidence="CONFIRMED",
                exploitability="LOCAL_PHYSICAL",
                status="Suspected (requires manual verification)",
                description=(
                    f"The signing key is {public_key}. Keys below 2048-bit RSA/DSA, or below "
                    "256-bit EC, are no longer considered adequate for a key whose compromise lets "
                    "an attacker publish updates for this application."
                ),
                evidence=evidence,
                remediation="Rotate to a 2048-bit (or larger) RSA key or a 256-bit EC key, using v3 key rotation.",
            ))

    validity = facts.get("validity", "")
    if validity:
        until = re.search(r"until:\s*(.+?)\s*$", validity)
        records.append(Record(
            severity="INFO", title="Signer Certificate Identity Recorded",
            masvs="MASVS-RESILIENCE-2", confidence="INFORMATIONAL",
            exploitability="LOCAL_PHYSICAL",
            status="Observation - evidence for the report",
            description=(
                "Signer identity and fingerprint, recorded so the assessed artifact can be tied to "
                "the build that was tested. Compare the SHA-256 fingerprint against the one the "
                "vendor publishes, and check that the validity period extends past "
                f"{PLAY_KEY_VALIDITY_FLOOR}, which Google Play requires of a signing key."
                + (f" Validity ends {until.group(1)}." if until else "")
            ),
            evidence=evidence,
            remediation="No change required; include the fingerprint in the report's scope section.",
        ))
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--min-sdk", help="minSdkVersion, used to scope the Janus finding")
    args = parser.parse_args()

    if not args.apk.is_file():
        print(f"apk not found: {args.apk}", file=sys.stderr)
        return 1
    try:
        jar_files = jar_signature_files(args.apk)
    except ValueError as exc:
        print(f"signature audit failed: {exc}", file=sys.stderr)
        return 1

    identifiers, note = signing_block_ids(args.apk)
    min_sdk = int(args.min_sdk) if args.min_sdk and args.min_sdk.isdigit() else None

    records = audit_schemes(identifiers, jar_files, note, apksigner_schemes(args.apk), min_sdk)
    records += audit_certificate(certificate_facts(args.apk), args.apk)

    for record in records:
        print(record.to_tsv())
    print(f"signature audit: {len(records)} structured observation(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
