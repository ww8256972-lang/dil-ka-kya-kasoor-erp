---
description: Generate or enhance the security assessment report
---

Generate or enhance the security assessment report from findings.

Arguments: $ARGUMENTS

Steps:
1. If $ARGUMENTS contains a findings directory path, use it
2. Otherwise, find the most recent `scan-*` directory's `findings/` subdirectory
3. Run normalization and inspect `findings-index.json`; use `triage-finding.sh` to record independently supported validation decisions and rationale
4. Run: `bash android-pt/scripts/generate-report.sh <findings-dir> --output <output-path> --include-candidates`
5. Read `analysis-queue.json` and `attack-chains.json` if present; verify each proposed chain end to end before describing it as exploitable
6. Read the generated report and keep candidates separate from validated findings
7. Enhance each validated finding with:
   - More detailed impact analysis with realistic attack scenarios
   - Specific remediation code examples (Java/Kotlin)
   - Cross-references between related findings (e.g., debuggable + backup = trivial data extraction)
   - MASVS v2.1.0 control mapping verification
8. Add an attack chain section only for combinations whose entry point, intermediate steps, and final impact have been independently verified. Keep remaining chains labelled as hypotheses with missing proof
9. Present the final report summary to the user
