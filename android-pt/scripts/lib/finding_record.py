#!/usr/bin/env python3
"""The record contract shared by the structured analysers.

A structured analyser (one that parses a format instead of matching patterns) emits one
tab-separated record per observation on stdout. The shell entry point reads those records
and writes them as Markdown findings, so both kinds of detector land in the same shape
that ``normalize-findings.sh`` consumes.

Newlines inside a field are encoded as the ASCII unit separator (0x1f) rather than as a
``\\n`` escape, so a value that legitimately contains a backslash cannot be mis-decoded by
the reader.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Record field separator for embedded newlines; chosen because none of the values an
#: analyser reports (manifest attributes, certificate fields, resource text) can contain it.
LINE_SEPARATOR = "\x1f"

#: Field order of a record. The shell reader destructures in exactly this order.
FIELDS = (
    "severity", "title", "masvs", "confidence",
    "exploitability", "status", "description", "evidence", "remediation",
)


def escape(value: str) -> str:
    return (
        value.strip()
        .replace("\t", " ")
        .replace("\r", "")
        .replace(LINE_SEPARATOR, " ")
        .replace("\n", LINE_SEPARATOR)
    )


@dataclass
class Record:
    severity: str
    title: str
    masvs: str
    confidence: str
    exploitability: str
    status: str
    description: str
    evidence: str
    remediation: str

    def to_tsv(self) -> str:
        return "\t".join(escape(getattr(self, name)) for name in FIELDS)
