---
description: Run an authorized Frida session and capture dynamic evidence
---

Run an authorized Frida session and capture dynamic evidence.

Arguments: $ARGUMENTS
Expected format: --confirm-active-testing --package com.example.app [--spawn|--attach] [--script hook.js] [--log-dir dir] [--device id]

CRITICAL: Always require explicit authorization before running. The script enforces `--confirm-active-testing`.
CRITICAL: Do not generate Frida scripts here. Use only a script the user explicitly provided or requested after code review.

Steps:
1. Confirm scope and authorization for dynamic testing.
2. Verify ADB device availability and Frida version compatibility.
3. If a Frida script is provided, quickly inspect that it targets actual app classes/methods.
4. Run `bash android-pt/scripts/frida-session.sh --confirm-active-testing --package <pkg> ...`.
5. Preserve the generated evidence directory:
   - `session.json`
   - `device.json`
   - `app.json`
   - `frida-command.txt`
   - `frida.log`
   - `hook-events.json` (structured readiness/hit/error summary when the script emits `APT_EVENT`)
   - `logcat.txt`
   - `traffic-notes.md`
   - `analyst-notes.md`
6. Inspect `hook-events.json`: readiness, invocation, and changed security behavior are distinct observations. Summarize runtime evidence and map independently confirmed issues to OWASP MASVS v2.1.0 controls.
