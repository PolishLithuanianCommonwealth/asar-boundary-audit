from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Dict, List, Sequence

from .parser import BundleSourceFile


SEVERITY_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    cwe: str
    file: str
    line: int
    title: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


_LINE_RULES = [
    (
        "ASAR001",
        "critical",
        "CWE-250",
        "nodeIntegration enabled in BrowserWindow webPreferences",
        re.compile(r"\bnodeIntegration\s*:\s*true\b"),
        "Set nodeIntegration: false and expose narrow helpers via contextBridge.",
    ),
    (
        "ASAR002",
        "high",
        "CWE-693",
        "contextIsolation disabled in BrowserWindow webPreferences",
        re.compile(r"\bcontextIsolation\s*:\s*false\b"),
        "Keep contextIsolation: true so renderer prototypes cannot tamper with preload globals.",
    ),
    (
        "ASAR003",
        "medium",
        "CWE-269",
        "Chromium renderer sandbox explicitly disabled",
        re.compile(r"\bsandbox\s*:\s*false\b"),
        "Remove sandbox: false or scope privileged operations strictly to the main process.",
    ),
    (
        "ASAR004",
        "high",
        "CWE-346",
        "webSecurity disabled (same-origin policy bypassed)",
        re.compile(r"\bwebSecurity\s*:\s*false\b"),
        "Keep webSecurity: true and serve local assets via a custom scheme with strict path confinement.",
    ),
    (
        "ASAR005",
        "high",
        "CWE-94",
        "Raw ipcRenderer passthrough exposed on contextBridge",
        re.compile(
            r"exposeInMainWorld\s*\([\s\S]{0,600}?(?:ipcRenderer\.(?:invoke|send|on)\s*\(\s*(?!['\"`])[a-zA-Z_$][\w$]*|:\s*ipcRenderer\b)"
        ),
        "Do not forward arbitrary channel names from the renderer; wrap each permitted IPC action in a dedicated method.",
    ),
]

_IPC_HANDLER_RE = re.compile(r"\bipcMain\.(?:handle|handleOnce|on)\s*\(\s*(['\"`])([^'\"`]+)\1")
_OPEN_EXTERNAL_RE = re.compile(r"\bshell\.openExternal\s*\(([^)]+)\)")
_CUSTOM_PROTOCOL_RE = re.compile(
    r"\bprotocol\.(?:registerFileProtocol|registerBufferProtocol|handle)\s*\(\s*(['\"`])([^'\"`]+)\1"
)
_BROWSER_WINDOW_RE = re.compile(r"\bnew\s+BrowserWindow\s*\(")
_NAV_GUARD_RE = re.compile(r"\b(?:setWindowOpenHandler|will-navigate)\b")
_ORIGIN_CHECK_RE = re.compile(r"\b(?:senderFrame|sender\.getURL|validateSender|allowedOrigins)\b")
_SCHEME_ALLOWLIST_RE = re.compile(r"(?:https?:|new\s+URL\s*\(|\.protocol\s*===|\.startsWith\s*\(\s*['\"]https://)")
_PATH_CONFINEMENT_RE = re.compile(r"(?:path\.resolve|realpath|\.startsWith\s*\(|path\.relative)")


def _line_number(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _snippet(lines: Sequence[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:180]
    return ""


def scan_sources(sources: Sequence[BundleSourceFile]) -> List[Finding]:
    findings: List[Finding] = []

    for src in sources:
        if not src.logical_path.endswith((".js", ".cjs", ".mjs", ".ts", ".jsx", ".tsx")):
            continue

        lines = src.content.splitlines()

        for rule_id, severity, cwe, title, pattern, remediation in _LINE_RULES:
            for match in pattern.finditer(src.content):
                line_no = _line_number(src.content, match.start())
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        cwe=cwe,
                        file=src.logical_path,
                        line=line_no,
                        title=title,
                        evidence=_snippet(lines, line_no),
                        remediation=remediation,
                    )
                )

        for match in _IPC_HANDLER_RE.finditer(src.content):
            channel = match.group(2)
            line_no = _line_number(src.content, match.start())
            window = src.content[match.start() : match.start() + 900]
            if not _ORIGIN_CHECK_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="ASAR006",
                        severity="medium",
                        cwe="CWE-346",
                        file=src.logical_path,
                        line=line_no,
                        title=f"ipcMain handler '{channel}' lacks visible senderFrame origin check",
                        evidence=_snippet(lines, line_no),
                        remediation="Verify event.senderFrame.url against expected app origins before executing main-process actions.",
                    )
                )

        for match in _OPEN_EXTERNAL_RE.finditer(src.content):
            arg_expr = match.group(1).strip()
            if arg_expr.startswith(("'https://", '"https://', "`https://")):
                continue
            line_no = _line_number(src.content, match.start())
            window_start = max(0, match.start() - 450)
            window = src.content[window_start : match.end() + 150]
            if not _SCHEME_ALLOWLIST_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="ASAR007",
                        severity="high",
                        cwe="CWE-78",
                        file=src.logical_path,
                        line=line_no,
                        title="shell.openExternal invoked on dynamic input without explicit https: protocol allowlist",
                        evidence=_snippet(lines, line_no),
                        remediation="Parse candidate URLs with new URL(target) and allow only https: (or mailto: if required) before shell.openExternal.",
                    )
                )

        for match in _CUSTOM_PROTOCOL_RE.finditer(src.content):
            scheme = match.group(2)
            line_no = _line_number(src.content, match.start())
            window = src.content[match.start() : match.start() + 900]
            if not _PATH_CONFINEMENT_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="ASAR008",
                        severity="medium",
                        cwe="CWE-22",
                        file=src.logical_path,
                        line=line_no,
                        title=f"Custom protocol handler '{scheme}://' lacks visible root path-confinement check",
                        evidence=_snippet(lines, line_no),
                        remediation="Canonicalize resolved file paths with fs.realpath and verify containment inside the static asset directory.",
                    )
                )

        bw_match = _BROWSER_WINDOW_RE.search(src.content)
        if bw_match and not _NAV_GUARD_RE.search(src.content):
            line_no = _line_number(src.content, bw_match.start())
            findings.append(
                Finding(
                    rule_id="ASAR009",
                    severity="low",
                    cwe="CWE-601",
                    file=src.logical_path,
                    line=line_no,
                    title="BrowserWindow created without visible will-navigate or setWindowOpenHandler guard",
                    evidence=_snippet(lines, line_no),
                    remediation="Attach webContents.setWindowOpenHandler and 'will-navigate' listeners to restrict renderer navigation to trusted origins.",
                )
            )

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.file, f.line, f.rule_id))
    return findings
