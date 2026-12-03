"""Directory walker that applies detection rules to text files."""

from __future__ import annotations

from pathlib import Path

from .models import Finding
from .rules import Rule

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 2 * 1024 * 1024  # skip anything bigger; crypto usage lives in source, not blobs


def _looks_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def iter_files(root: Path):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def scan_file(path: Path, root: Path, rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    applicable = [r for r in rules if r.matches_file(path.name)]
    if not applicable:
        return findings
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return findings
        raw = path.read_bytes()
    except OSError:
        return findings
    if _looks_binary(raw[:4096]):
        return findings
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        return findings

    rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//")) and "test" not in path.name.lower():
            continue  # skip pure comment lines
        for rule in applicable:
            for match in rule.regex.finditer(line):
                findings.append(Finding(
                    rule_id=rule.id,
                    name=rule.name,
                    file_path=rel,
                    line=lineno,
                    column=match.start() + 1,
                    matched_text=match.group(0)[:120],
                    algorithm=rule.algorithm,
                    category=rule.category,
                    quantum_status=rule.quantum_status,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    message=rule.message,
                    pqc_replacement=rule.pqc_replacement,
                    hndl_exposure=rule.hndl_exposure,
                ))
    # de-duplicate identical hits
    seen = set()
    unique = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.column)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def scan_path(target: str | Path, rules: list[Rule]) -> list[Finding]:
    root = Path(target).resolve()
    if root.is_file():
        return scan_file(root, root.parent, rules)
    findings: list[Finding] = []
    for path in iter_files(root):
        findings.extend(scan_file(path, root, rules))
    return findings
