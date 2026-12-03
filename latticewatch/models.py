"""Data model for scan findings."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict


@dataclass
class Finding:
    """One cryptographic usage detected in a scanned file."""

    rule_id: str
    name: str
    file_path: str
    line: int
    column: int
    matched_text: str
    algorithm: str
    category: str
    quantum_status: str  # "vulnerable" (Shor), "weakened" (Grover), "broken" (classically broken)
    severity: str
    cwe: list[str]
    message: str
    pqc_replacement: str
    hndl_exposure: bool  # harvest-now-decrypt-later: confidentiality data caught today can be decrypted later
    priority: int = 0
    rationale: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)
