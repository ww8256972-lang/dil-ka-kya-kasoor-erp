#!/usr/bin/env python3
"""Structured AndroidManifest.xml and Network Security Config audit.

Pattern matching cannot answer the questions that decide an Android app's attack
surface. ``grep -c 'android:exported="true"'`` misses every component that is
exported *implicitly* (an ``<intent-filter>`` and no ``android:exported``
attribute, which the platform exports on ``targetSdk < 31``) and it counts
components that a permission already guards. Both errors propagate into every
later assessment phase, so this module parses the manifest instead.

Output is a tab-separated record per observation on stdout, consumed by
``vuln-scan.sh``; the record contract lives in ``finding_record``. Every record
states a structural fact about the manifest; whether that fact is exploitable
still requires the independent validation pass.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path

from finding_record import Record

ANDROID_NS = "http://schemas.android.com/apk/res/android"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

# Broadcasts only the system can send. A receiver whose filters contain nothing
# else is not reachable from another app, so it is recorded as an observation
# instead of an exposure. Deliberately short: an unlisted action is treated as
# attacker-reachable, which is the conservative direction.
PROTECTED_BROADCASTS = frozenset({
    "android.intent.action.BOOT_COMPLETED",
    "android.intent.action.LOCKED_BOOT_COMPLETED",
    "android.intent.action.MY_PACKAGE_REPLACED",
    "android.intent.action.MY_PACKAGE_SUSPENDED",
    "android.intent.action.MY_PACKAGE_UNSUSPENDED",
    "android.intent.action.PACKAGE_ADDED",
    "android.intent.action.PACKAGE_REMOVED",
    "android.intent.action.PACKAGE_REPLACED",
    "android.intent.action.ACTION_POWER_CONNECTED",
    "android.intent.action.ACTION_POWER_DISCONNECTED",
    "android.intent.action.BATTERY_LOW",
    "android.intent.action.BATTERY_OKAY",
    "android.intent.action.BATTERY_CHANGED",
    "android.intent.action.DEVICE_STORAGE_LOW",
    "android.intent.action.DEVICE_STORAGE_OK",
    "android.intent.action.SCREEN_ON",
    "android.intent.action.SCREEN_OFF",
    "android.intent.action.USER_PRESENT",
    "android.intent.action.TIME_SET",
    "android.intent.action.TIMEZONE_CHANGED",
    "android.intent.action.DATE_CHANGED",
    "android.intent.action.LOCALE_CHANGED",
    "android.intent.action.AIRPLANE_MODE",
    "android.net.conn.CONNECTIVITY_CHANGE",
    "android.net.wifi.STATE_CHANGE",
    "android.net.wifi.WIFI_STATE_CHANGED",
})

# Google Play requires API 35 for new apps and updates since August 2025 and API
# 36 from August 2026. Anything below the current floor misses platform
# enforcement the app would otherwise inherit for free.
PLAY_TARGET_SDK_FLOOR = 35
PLAY_TARGET_SDK_NEXT = 36
# Network Security Config is honoured from API 24, and cleartext is denied by
# default from API 28. A lower minSdk means neither holds on part of the fleet.
NSC_MIN_SDK = 24
CLEARTEXT_DEFAULT_DENY_SDK = 28


def attr(element: ElementTree.Element, name: str) -> str:
    return element.get(f"{{{ANDROID_NS}}}{name}", "")


def component_name(element: ElementTree.Element) -> str:
    return attr(element, "name") or "(unnamed)"


def strip_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def iter_components(root: ElementTree.Element):
    for application in root.iter():
        if strip_tag(application.tag) != "application":
            continue
        for child in application:
            if strip_tag(child.tag) in COMPONENT_TAGS:
                yield child


def filter_actions(component: ElementTree.Element) -> list[str]:
    actions: list[str] = []
    for child in component:
        if strip_tag(child.tag) != "intent-filter":
            continue
        for node in child:
            if strip_tag(node.tag) == "action":
                actions.append(attr(node, "name"))
    return actions


def is_launcher(component: ElementTree.Element) -> bool:
    for child in component:
        if strip_tag(child.tag) != "intent-filter":
            continue
        actions = {attr(node, "name") for node in child if strip_tag(node.tag) == "action"}
        categories = {attr(node, "name") for node in child if strip_tag(node.tag) == "category"}
        if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
            return True
    return False


def has_intent_filter(component: ElementTree.Element) -> bool:
    return any(strip_tag(child.tag) == "intent-filter" for child in component)


def guard_permissions(component: ElementTree.Element) -> list[str]:
    names = [
        attr(component, "permission"),
        attr(component, "readPermission"),
        attr(component, "writePermission"),
    ]
    return [name for name in names if name]


def parse_sdk_versions(root: ElementTree.Element, apktool_yml: Path | None) -> tuple[str, str]:
    """Return (minSdkVersion, targetSdkVersion) as strings, empty when unknown.

    apktool moves ``<uses-sdk>`` out of the manifest and into ``apktool.yml``, so
    reading only the manifest silently yields nothing on an apktool tree.
    """
    minimum = ""
    target = ""
    for element in root.iter():
        if strip_tag(element.tag) == "uses-sdk":
            minimum = attr(element, "minSdkVersion") or minimum
            target = attr(element, "targetSdkVersion") or target
    if (not minimum or not target) and apktool_yml and apktool_yml.is_file():
        text = apktool_yml.read_text(encoding="utf-8", errors="replace")
        if not minimum:
            match = re.search(r"^\s*minSdkVersion:\s*['\"]?(\d+)", text, re.M)
            minimum = match.group(1) if match else minimum
        if not target:
            match = re.search(r"^\s*targetSdkVersion:\s*['\"]?(\d+)", text, re.M)
            target = match.group(1) if match else target
    return minimum, target


def as_int(value: str) -> int | None:
    return int(value) if value.isdigit() else None


def locate_nsc(root: ElementTree.Element, tree: Path | None) -> tuple[str, Path | None]:
    """Resolve android:networkSecurityConfig to a decoded XML file."""
    reference = ""
    for element in root.iter():
        if strip_tag(element.tag) == "application":
            reference = attr(element, "networkSecurityConfig")
            break
    if not reference or tree is None:
        return reference, None
    name = reference.rsplit("/", 1)[-1]
    if not name:
        return reference, None
    for candidate in sorted(tree.rglob(f"res/xml/{name}.xml")):
        return reference, candidate
    return reference, None


def audit_components(root: ElementTree.Element, target_sdk: int | None) -> list[Record]:
    records: list[Record] = []
    implicit: list[str] = []
    implicit_system_only: list[str] = []
    unguarded: list[str] = []
    unknown_flag: list[str] = []
    weak_guard_normal: list[str] = []
    weak_guard_dangerous: list[str] = []
    grant_uri: list[str] = []

    declared_levels: dict[str, str] = {}
    for element in root.iter():
        if strip_tag(element.tag) == "permission":
            name = attr(element, "name")
            if name:
                # An omitted protectionLevel defaults to "normal": any installed
                # app is granted it without user interaction.
                declared_levels[name] = (attr(element, "protectionLevel") or "normal").lower()

    for component in iter_components(root):
        kind = strip_tag(component.tag)
        name = component_name(component)
        label = f"{kind} {name}"
        exported_raw = attr(component, "exported").strip().lower()
        guards = guard_permissions(component)

        if exported_raw == "true":
            exported = True
        elif exported_raw == "false":
            exported = False
        elif exported_raw:
            unknown_flag.append(f"{label} (android:exported=\"{attr(component, 'exported')}\")")
            exported = True
        elif has_intent_filter(component):
            exported = True
            if is_launcher(component):
                exported = False  # Launcher entry point: exported by design.
            else:
                actions = [action for action in filter_actions(component) if action]
                if kind == "receiver" and actions and all(a in PROTECTED_BROADCASTS for a in actions):
                    implicit_system_only.append(f"{label} -> {', '.join(sorted(set(actions)))}")
                    exported = False
                else:
                    implicit.append(label + (f" -> {', '.join(sorted(set(actions)))}" if actions else ""))
        else:
            # A provider with no intent-filter and no exported attribute is still
            # exported below targetSdk 17; everything else defaults to private.
            exported = kind == "provider" and (target_sdk is None or target_sdk < 17)
            if exported:
                implicit.append(f"{label} (provider default export below targetSdk 17)")

        if exported and not guards:
            unguarded.append(label)

        for guard in guards:
            level = declared_levels.get(guard)
            if not exported or level is None:
                continue
            tokens = {token.strip() for token in level.replace("|", " ").split()}
            if tokens & {"signature", "signatureorsystem", "privileged", "system"}:
                continue
            entry = f"{label} guarded by {guard} (protectionLevel=\"{level}\")"
            if "dangerous" in tokens:
                weak_guard_dangerous.append(entry)
            else:
                weak_guard_normal.append(entry)

        if kind == "provider" and attr(component, "grantUriPermissions").strip().lower() == "true":
            authorities = attr(component, "authorities") or "(no authorities)"
            grant_uri.append(f"{label} authorities={authorities}")

    if implicit:
        sdk_note = (
            f"The manifest declares targetSdk {target_sdk}, where the platform requires an explicit "
            "android:exported attribute, so this manifest should be re-read from the original APK."
            if target_sdk is not None and target_sdk >= 31
            else "On targetSdk below 31 the platform exports these components, so any installed app can reach them."
        )
        records.append(Record(
            severity="HIGH" if target_sdk is None or target_sdk < 31 else "MEDIUM",
            title="Implicitly Exported Components",
            masvs="MASVS-PLATFORM-1",
            confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                f"{len(implicit)} component(s) declare an <intent-filter> without an explicit "
                "android:exported attribute. " + sdk_note + " Pattern-based scanners that grep for "
                "android:exported=\"true\" never report these, so they are frequently missing from the "
                "assessed attack surface. The launcher activity and receivers filtering only "
                "system-protected broadcasts are excluded from this list."
            ),
            evidence="\n".join(implicit),
            remediation=(
                "Declare android:exported explicitly on every component with an intent-filter. Set it to "
                "false unless external access is required, and guard the remaining exports with a "
                "signature-level permission."
            ),
        ))

    if unknown_flag:
        records.append(Record(
            severity="MEDIUM", title="Indeterminate Component Export Flag",
            masvs="MASVS-PLATFORM-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "android:exported resolves to a resource or build-time reference rather than a literal "
                "boolean, so the export state cannot be determined from the manifest alone."
            ),
            evidence="\n".join(unknown_flag),
            remediation="Resolve the referenced value per build variant and confirm the shipped state on device.",
        ))

    if unguarded:
        records.append(Record(
            severity="MEDIUM", title="Exported Components Without Permission Guard",
            masvs="MASVS-PLATFORM-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                f"{len(unguarded)} exported component(s) declare no android:permission, readPermission or "
                "writePermission. Any app on the device can interact with them. Components that a "
                "permission already guards are deliberately excluded from this count so that the figure "
                "reflects the reachable surface rather than the total number of exports."
            ),
            evidence="\n".join(unguarded),
            remediation=(
                "Set android:exported=\"false\" where external access is unnecessary. Otherwise require a "
                "signature-level permission and validate every incoming Intent."
            ),
        ))

    if weak_guard_normal:
        records.append(Record(
            severity="HIGH", title="Exported Component Guarded by Weak Custom Permission",
            masvs="MASVS-PLATFORM-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "Exported component(s) are guarded by a custom permission declared with "
                "protectionLevel \"normal\" (the default when the attribute is omitted). The system grants "
                "normal permissions to any requesting app at install time without user interaction, so "
                "the guard provides no isolation and the component is effectively unprotected."
            ),
            evidence="\n".join(weak_guard_normal),
            remediation=(
                "Declare the permission with android:protectionLevel=\"signature\" so that only "
                "applications signed with the same key are granted it."
            ),
        ))

    if weak_guard_dangerous:
        records.append(Record(
            severity="MEDIUM", title="Exported Component Guarded by Dangerous-Level Permission",
            masvs="MASVS-PLATFORM-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "Exported component(s) are guarded by a custom permission declared at the \"dangerous\" "
                "protection level. A malicious app can request it and obtain access once the user accepts "
                "the runtime prompt, so the guard relies on user judgement rather than on the signature."
            ),
            evidence="\n".join(weak_guard_dangerous),
            remediation="Use android:protectionLevel=\"signature\" for permissions that guard internal IPC surfaces.",
        ))

    if grant_uri:
        records.append(Record(
            severity="MEDIUM", title="Content Provider Grants URI Permissions",
            masvs="MASVS-PLATFORM-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "Provider(s) set android:grantUriPermissions=\"true\", so a component can hand temporary "
                "read or write access to its URIs to any app via Intent flags. This is normal for a "
                "FileProvider and dangerous when combined with a broad <paths> declaration or with an "
                "exported component that forwards an attacker-supplied Intent."
            ),
            evidence="\n".join(grant_uri),
            remediation=(
                "Narrow the provider <paths> to the directories actually shared and never forward an "
                "attacker-controlled Intent that carries URI grant flags."
            ),
        ))

    if implicit_system_only:
        records.append(Record(
            severity="INFO", title="Receivers Exported for System Broadcasts Only",
            masvs="MASVS-PLATFORM-1", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Observation - correlate with receiver logic",
            description=(
                "Receiver(s) are implicitly exported but filter only broadcasts that the system alone can "
                "send, so another application cannot trigger them directly. Recorded for completeness of "
                "the component inventory."
            ),
            evidence="\n".join(implicit_system_only),
            remediation="Declare android:exported explicitly to document the intent of each receiver.",
        ))

    return records


def audit_manifest_flags(root: ElementTree.Element) -> list[Record]:
    records: list[Record] = []
    shared_uid = ""
    for element in root.iter():
        if strip_tag(element.tag) == "manifest":
            shared_uid = attr(element, "sharedUserId")
            break
    if shared_uid:
        records.append(Record(
            severity="MEDIUM", title="Shared User ID Declared",
            masvs="MASVS-STORAGE-1", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Suspected (requires manual verification)",
            description=(
                f"The manifest declares android:sharedUserId=\"{shared_uid}\". Every application signed "
                "with the same key and declaring the same identifier shares this app's Linux UID, and "
                "therefore its private data directory. A weakness in any one of those apps exposes this "
                "app's stored data. The attribute is deprecated since API 29."
            ),
            evidence=f"android:sharedUserId=\"{shared_uid}\"",
            remediation=(
                "Remove android:sharedUserId and share data through an explicitly guarded provider or "
                "service instead. Migration requires care: removing it resets the app's data directory."
            ),
        ))
    return records


def audit_sdk(minimum: str, target: str) -> list[Record]:
    records: list[Record] = []
    target_value = as_int(target)
    min_value = as_int(minimum)

    if target_value is None:
        records.append(Record(
            severity="HIGH", title="Missing targetSdkVersion Declaration",
            masvs="MASVS-CODE-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "No targetSdkVersion could be determined from the manifest or from apktool.yml. When the "
                "value is absent the platform applies legacy compatibility behaviour, which disables a "
                "large set of later security enforcements."
            ),
            evidence="No targetSdkVersion in <uses-sdk> or apktool.yml sdkInfo",
            remediation=f"Declare targetSdkVersion {PLAY_TARGET_SDK_FLOOR} or higher.",
        ))
    elif target_value < PLAY_TARGET_SDK_FLOOR:
        records.append(Record(
            severity="MEDIUM", title="Low targetSdkVersion",
            masvs="MASVS-CODE-1", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Suspected (requires manual verification)",
            description=(
                f"The application targets SDK {target_value}, below the current Google Play floor of "
                f"{PLAY_TARGET_SDK_FLOOR} for new apps and updates ({PLAY_TARGET_SDK_NEXT} from August "
                "2026). A low target disables platform enforcement the app would otherwise inherit, "
                "notably mandatory explicit component export (31), restricted non-SDK interface access, "
                "and immutable-by-default PendingIntent handling (34)."
            ),
            evidence=f"targetSdkVersion={target_value}",
            remediation=(
                f"Raise targetSdkVersion to at least {PLAY_TARGET_SDK_FLOOR} and re-test the component "
                "export, PendingIntent and storage behaviour that the newer platform enforces."
            ),
        ))

    if min_value is not None and min_value < NSC_MIN_SDK:
        records.append(Record(
            severity="MEDIUM", title="Low minSdkVersion Weakens Platform Baseline",
            masvs="MASVS-CODE-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                f"The application supports API {min_value}. Below API {NSC_MIN_SDK} the Network Security "
                "Config is ignored entirely, so declarative pinning and cleartext restrictions do not "
                f"apply on those devices, and below API {CLEARTEXT_DEFAULT_DENY_SDK} cleartext traffic is "
                "permitted by default. Controls verified on a modern device may be absent across the "
                "supported range."
            ),
            evidence=f"minSdkVersion={min_value}",
            remediation=(
                f"Raise minSdkVersion to {CLEARTEXT_DEFAULT_DENY_SDK} or higher, or enforce TLS and "
                "pinning in code so the guarantees do not depend on the platform version."
            ),
        ))
    elif min_value is not None and min_value < CLEARTEXT_DEFAULT_DENY_SDK:
        records.append(Record(
            severity="LOW", title="minSdkVersion Below Cleartext-Deny Default",
            masvs="MASVS-NETWORK-1", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                f"The application supports API {min_value}. Cleartext traffic is only denied by default "
                f"from API {CLEARTEXT_DEFAULT_DENY_SDK}, so on older supported devices plaintext HTTP is "
                "permitted unless the Network Security Config forbids it explicitly."
            ),
            evidence=f"minSdkVersion={min_value}",
            remediation=(
                "Set cleartextTrafficPermitted=\"false\" in the base-config of the Network Security "
                "Config so the restriction does not depend on the platform default."
            ),
        ))
    return records


def audit_nsc(path: Path, reference: str) -> list[Record]:
    records: list[Record] = []
    try:
        root = ElementTree.parse(path).getroot()
    except (OSError, ElementTree.ParseError) as exc:
        return [Record(
            severity="INFO", title="Network Security Config Not Parsed",
            masvs="MASVS-NETWORK-1", confidence="INFORMATIONAL",
            exploitability="REMOTE_INTERACTION",
            status="Observation - review the file manually",
            description=f"The referenced Network Security Config could not be parsed: {exc}",
            evidence=f"{path}", remediation="Review the file manually.",
        )]

    cleartext: list[str] = []
    user_anchors: list[str] = []
    debug_user_anchors: list[str] = []

    def domains_of(element: ElementTree.Element) -> str:
        names = [(node.text or "").strip() for node in element if strip_tag(node.tag) == "domain"]
        names = [name for name in names if name]
        return ", ".join(names) if names else "(no domain listed)"

    def walk(element: ElementTree.Element, in_debug: bool) -> None:
        tag = strip_tag(element.tag)
        debug = in_debug or tag == "debug-overrides"
        if tag in {"base-config", "domain-config"}:
            permitted = element.get("cleartextTrafficPermitted", "").strip().lower()
            if permitted == "true":
                scope = "base-config" if tag == "base-config" else f"domain-config: {domains_of(element)}"
                cleartext.append(f"{scope} -> cleartextTrafficPermitted=\"true\"" + (" [debug-overrides]" if debug else ""))
        if tag == "certificates" and element.get("src", "").strip().lower() == "user":
            target = debug_user_anchors if debug else user_anchors
            target.append(f"{path.name}: <certificates src=\"user\"/>")
        for child in element:
            walk(child, debug)

    walk(root, False)

    if cleartext:
        non_debug = [entry for entry in cleartext if "[debug-overrides]" not in entry]
        records.append(Record(
            severity="HIGH" if non_debug else "LOW",
            title="Cleartext Traffic Permitted by Network Security Config",
            masvs="MASVS-NETWORK-1", confidence="CONFIRMED",
            exploitability="REMOTE_NO_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "The Network Security Config permits cleartext traffic. This is the common way an app "
                "that sets android:usesCleartextTraffic=\"false\" still sends plaintext HTTP to specific "
                "hosts, and a manifest-only check never reveals it. Traffic to the listed scopes can be "
                "read and modified by anyone on the network path."
                + ("" if non_debug else " The permission appears only inside <debug-overrides>, so it "
                   "applies to debuggable builds only.")
            ),
            evidence="\n".join(cleartext),
            remediation=(
                "Remove cleartextTrafficPermitted=\"true\" and migrate the listed hosts to HTTPS. Where a "
                "transition period is unavoidable, scope it to the narrowest domain and track its removal."
            ),
        ))

    if user_anchors:
        records.append(Record(
            severity="HIGH", title="Network Security Config Trusts User-Installed CAs",
            masvs="MASVS-NETWORK-2", confidence="CONFIRMED",
            exploitability="REMOTE_INTERACTION",
            status="Suspected (requires manual verification)",
            description=(
                "The Network Security Config declares <certificates src=\"user\"/> outside "
                "<debug-overrides>, so the release build trusts certificate authorities installed by the "
                "device user or by a device administrator. Any party able to install a CA can intercept "
                "and modify TLS traffic without triggering a certificate error. This is usually a debug "
                "configuration shipped to production."
            ),
            evidence="\n".join(user_anchors),
            remediation=(
                "Restrict the release trust anchors to <certificates src=\"system\"/> and move any "
                "user-CA trust into <debug-overrides>, which the platform applies only to debuggable builds."
            ),
        ))

    if debug_user_anchors:
        records.append(Record(
            severity="INFO", title="Debug-Only User CA Trust Declared",
            masvs="MASVS-NETWORK-2", confidence="CONFIRMED",
            exploitability="LOCAL_PHYSICAL",
            status="Observation - confirms interception path for debuggable builds",
            description=(
                "User-installed CA trust is declared inside <debug-overrides>, which the platform applies "
                "only to debuggable builds. Recorded because it determines whether traffic interception "
                "needs a pinning bypass on a debug build."
            ),
            evidence="\n".join(debug_user_anchors),
            remediation="No change required; confirm the release build does not set android:debuggable.",
        ))

    if not records:
        records.append(Record(
            severity="INFO", title="Network Security Config Reviewed",
            masvs="MASVS-NETWORK-1", confidence="INFORMATIONAL",
            exploitability="REMOTE_INTERACTION",
            status="Observation - no permissive setting found",
            description=(
                f"The Network Security Config referenced as {reference} was parsed and declares neither "
                "cleartext permission nor user-installed CA trust."
            ),
            evidence=f"{path}",
            remediation="No change required.",
        ))
    return records


def audit_cleartext_default(
    root: ElementTree.Element, nsc_reference: str, target: str,
) -> list[Record]:
    """Cleartext permitted purely by platform default, with nothing declaring otherwise."""
    target_value = as_int(target)
    if target_value is None or target_value >= CLEARTEXT_DEFAULT_DENY_SDK:
        return []
    if nsc_reference:
        return []
    for element in root.iter():
        if strip_tag(element.tag) == "application" and attr(element, "usesCleartextTraffic"):
            return []
    return [Record(
        severity="MEDIUM", title="Cleartext Traffic Permitted by Platform Default",
        masvs="MASVS-NETWORK-1", confidence="CONFIRMED",
        exploitability="REMOTE_NO_INTERACTION",
        status="Suspected (requires manual verification)",
        description=(
            f"The application targets SDK {target_value} and declares neither "
            "android:usesCleartextTraffic nor a Network Security Config. Cleartext traffic is only denied "
            f"by default from API {CLEARTEXT_DEFAULT_DENY_SDK}, so plaintext HTTP is permitted. No "
            "manifest attribute records this, which is why an attribute-based check reports nothing."
        ),
        evidence=f"targetSdkVersion={target_value}, no usesCleartextTraffic, no networkSecurityConfig",
        remediation=(
            "Add a Network Security Config with cleartextTrafficPermitted=\"false\" in the base-config, "
            "or set android:usesCleartextTraffic=\"false\" on <application>."
        ),
    )]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--tree", type=Path, help="decompiled root used to resolve res/xml references")
    parser.add_argument("--apktool-yml", type=Path, help="apktool.yml holding sdkInfo when <uses-sdk> was moved")
    args = parser.parse_args()

    try:
        root = ElementTree.parse(args.manifest).getroot()
    except (OSError, ElementTree.ParseError) as exc:
        print(f"manifest audit failed to parse {args.manifest}: {exc}", file=sys.stderr)
        return 1

    apktool_yml = args.apktool_yml
    if apktool_yml is None:
        candidate = args.manifest.parent / "apktool.yml"
        apktool_yml = candidate if candidate.is_file() else None

    minimum, target = parse_sdk_versions(root, apktool_yml)
    target_value = as_int(target)
    nsc_reference, nsc_path = locate_nsc(root, args.tree)

    records: list[Record] = []
    records += audit_components(root, target_value)
    records += audit_manifest_flags(root)
    records += audit_sdk(minimum, target)
    records += audit_cleartext_default(root, nsc_reference, target)
    if nsc_path is not None:
        records += audit_nsc(nsc_path, nsc_reference)
    elif nsc_reference:
        records.append(Record(
            severity="INFO", title="Network Security Config Not Located",
            masvs="MASVS-NETWORK-1", confidence="INFORMATIONAL",
            exploitability="REMOTE_INTERACTION",
            status="Observation - resource not found in the decompiled tree",
            description=(
                f"The manifest references {nsc_reference} but the decoded resource was not found. The "
                "cleartext and trust-anchor configuration could not be reviewed."
            ),
            evidence=f"android:networkSecurityConfig=\"{nsc_reference}\"",
            remediation="Decode resources with apktool and re-run the scan to review the configuration.",
        ))

    for record in records:
        print(record.to_tsv())
    print(f"manifest audit: {len(records)} structured observation(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
