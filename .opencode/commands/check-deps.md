---
description: Check and install Android PT tool dependencies
---

Check and optionally install Android penetration testing tool dependencies.

Python 3.10+ is required for normalization, coverage, triage, report generation, and corpus verification. Pip, Frida, objection, proxy tools, and supplementary analyzers remain optional.

Arguments: $ARGUMENTS

Run: `export PATH="$HOME/tools/jadx/bin:$HOME/tools/bin:$PATH" && bash android-pt/scripts/check-deps.sh $ARGUMENTS`

If dependencies are missing and `--install` was not passed, ask the user if they want to auto-install. If yes, re-run with `--install`.

For WSL environments: if Frida/objection are missing, note they need a Python virtual environment:
```
python3 -m venv ~/frida-venv
source ~/frida-venv/bin/activate
pip install frida-tools objection
```
