from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Sequence

from . import __version__
from .parser import AsarFormatError, load_target_sources
from .scanner import SEVERITY_RANK, Finding, scan_sources


def findings_to_sarif(findings: Sequence[Finding]) -> Dict[str, object]:
    rules_seen: Dict[str, Dict[str, object]] = {}
    results: List[Dict[str, object]] = []
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}

    for f in findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "properties": {"cwe": f.cwe, "severity": f.severity},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.title} ({f.cwe}). {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line, "snippet": {"text": f.evidence}},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "asar-boundary-audit",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def format_text_report(target: Path, file_count: int, findings: Sequence[Finding]) -> str:
    lines = [
        f"Target: {target} ({file_count} source files inspected)",
        f"Findings: {len(findings)}",
    ]
    if not findings:
        lines.append("No Electron renderer-to-main boundary issues flagged.")
        return "\n".join(lines)

    lines.append("")
    for f in findings:
        lines.append(f"[{f.severity.upper():8}] {f.rule_id} ({f.cwe}) {f.file}:{f.line}")
        lines.append(f"  Issue: {f.title}")
        if f.evidence:
            lines.append(f"  Code : {f.evidence}")
        lines.append(f"  Fix  : {f.remediation}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="asar-audit",
        description="Audit packaged Electron .asar bundles or directories for IPC and webPreferences boundary flaws.",
    )
    parser.add_argument("target", help="Path to an app.asar file or unpacked Electron source directory")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="Output format")
    parser.add_argument("-o", "--output", metavar="FILE", help="Write report to a UTF-8 file instead of stdout")
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Return exit code 1 if any finding meets or exceeds this severity",
    )
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    try:
        sources = load_target_sources(target_path)
    except (FileNotFoundError, AsarFormatError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = scan_sources(sources)

    if args.format == "json":
        payload = {
            "target": str(target_path),
            "inspected_files": len(sources),
            "findings": [f.to_dict() for f in findings],
        }
        rendered = json.dumps(payload, indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(findings_to_sarif(findings), indent=2)
    else:
        rendered = format_text_report(target_path, len(sources), findings)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
