"""Machine-readable JSON report: findings plus a cryptography inventory summary."""

from __future__ import annotations

from datetime import datetime, timezone

from .. import __version__
from ..advisory import CATEGORY_ADVISORY, NIST_ANNOUNCEMENT_URL, NIST_PQC_PROJECT_URL
from ..models import Finding
from ..scoring import band


def build_report(findings: list[Finding], target: str) -> dict:
    by_algorithm: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_band: dict[str, int] = {}
    for f in findings:
        by_algorithm[f.algorithm] = by_algorithm.get(f.algorithm, 0) + 1
        by_status[f.quantum_status] = by_status.get(f.quantum_status, 0) + 1
        b = band(f.priority)
        by_band[b] = by_band.get(b, 0) + 1

    return {
        "tool": {"name": "LatticeWatch", "version": __version__},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "summary": {
            "total_findings": len(findings),
            "by_quantum_status": by_status,
            "by_algorithm": dict(sorted(by_algorithm.items(), key=lambda kv: -kv[1])),
            "by_priority_band": by_band,
        },
        "migration_advisory": CATEGORY_ADVISORY,
        "references": [NIST_ANNOUNCEMENT_URL, NIST_PQC_PROJECT_URL],
        "findings": [f.to_dict() for f in findings],
    }
