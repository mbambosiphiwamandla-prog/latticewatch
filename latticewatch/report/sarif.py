"""SARIF 2.1.0 output, compatible with GitHub code scanning upload."""

from __future__ import annotations

from .. import __version__
from ..models import Finding

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def build_sarif(findings: list[Finding], target: str) -> dict:
    rules_meta = {}
    for f in findings:
        rules_meta.setdefault(f.rule_id, {
            "id": f.rule_id,
            "name": f.name,
            "shortDescription": {"text": f.name},
            "fullDescription": {"text": f.message},
            "help": {"text": f"Migrate to: {f.pqc_replacement}. CWE: {', '.join(f.cwe)}."},
            "properties": {"algorithm": f.algorithm, "quantum_status": f.quantum_status,
                           "priority": f.priority},
        })

    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.message} Priority {f.priority}/100. "
                                f"Migration: {f.pqc_replacement}."},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file_path},
                    "region": {"startLine": f.line, "startColumn": f.column},
                }
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "LatticeWatch", "version": __version__,
                                "informationUri": "https://csrc.nist.gov/Projects/post-quantum-cryptography/",
                                "rules": list(rules_meta.values())}},
            "results": results,
        }],
    }
