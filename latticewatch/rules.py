"""Loading and validation of JSON detection rules."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

REQUIRED_FIELDS = {
    "id", "name", "pattern", "file_globs", "algorithm", "category",
    "quantum_status", "severity", "cwe", "message", "pqc_replacement",
    "hndl_exposure",
}
VALID_CATEGORIES = {
    "key-exchange", "asymmetric-encryption", "signature", "hash",
    "symmetric", "protocol", "dependency",
}
VALID_QUANTUM_STATUS = {"vulnerable", "weakened", "broken"}
VALID_SEVERITY = {"critical", "high", "medium", "low"}


@dataclass
class Rule:
    id: str
    name: str
    regex: re.Pattern
    file_globs: list[str]
    algorithm: str
    category: str
    quantum_status: str
    severity: str
    cwe: list[str]
    message: str
    pqc_replacement: str
    hndl_exposure: bool

    def matches_file(self, filename: str) -> bool:
        from fnmatch import fnmatch
        return any(fnmatch(filename, g) for g in self.file_globs)


def _validate(raw: dict, source: Path) -> Rule:
    missing = REQUIRED_FIELDS - raw.keys()
    if missing:
        raise ValueError(f"{source}: rule {raw.get('id', '?')} missing fields: {sorted(missing)}")
    if raw["category"] not in VALID_CATEGORIES:
        raise ValueError(f"{source}: rule {raw['id']} has bad category {raw['category']!r}")
    if raw["quantum_status"] not in VALID_QUANTUM_STATUS:
        raise ValueError(f"{source}: rule {raw['id']} has bad quantum_status {raw['quantum_status']!r}")
    if raw["severity"] not in VALID_SEVERITY:
        raise ValueError(f"{source}: rule {raw['id']} has bad severity {raw['severity']!r}")
    return Rule(
        id=raw["id"],
        name=raw["name"],
        regex=re.compile(raw["pattern"]),
        file_globs=list(raw["file_globs"]),
        algorithm=raw["algorithm"],
        category=raw["category"],
        quantum_status=raw["quantum_status"],
        severity=raw["severity"],
        cwe=list(raw["cwe"]),
        message=raw["message"],
        pqc_replacement=raw["pqc_replacement"],
        hndl_exposure=bool(raw["hndl_exposure"]),
    )


def load_rules(rules_dir: str | Path) -> list[Rule]:
    """Load every *.json rule file in rules_dir, sorted by rule id."""
    rules_path = Path(rules_dir)
    if not rules_path.is_dir():
        raise FileNotFoundError(f"rules directory not found: {rules_path}")
    rules: list[Rule] = []
    for rule_file in sorted(rules_path.glob("*.json")):
        raw_rules = json.loads(rule_file.read_text(encoding="utf-8"))
        if not isinstance(raw_rules, list):
            raise ValueError(f"{rule_file}: top level must be a list of rules")
        for raw in raw_rules:
            rules.append(_validate(raw, rule_file))
    if not rules:
        raise ValueError(f"no rules found in {rules_path}")
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids in rules directory")
    return rules


def default_rules_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "rules"
