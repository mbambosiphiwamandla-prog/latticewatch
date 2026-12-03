"""Explainable migration-priority scoring.

Every finding gets a 0-100 score with the reasons attached, so a reviewer can
see *why* one finding outranks another instead of trusting an opaque number.
"""

from __future__ import annotations

from .models import Finding

BASE_BY_STATUS = {
    "broken": 80,      # classically broken already (DES, RC4, MD5, SHA-1) - no quantum computer needed
    "vulnerable": 65,  # falls to Shor's algorithm on a cryptographically relevant quantum computer
    "weakened": 40,    # loses security margin to Grover's algorithm (e.g. AES-128, short hashes)
}

HNDL_BONUS = 15        # harvest-now-decrypt-later: traffic/data captured today is readable on Q-day
DEPENDENCY_BONUS = 5   # pinned dependency pulls the algorithm in transitively; fix needs a version bump
WEAK_KEY_BONUS = 10    # weak even by classical standards (e.g. RSA-1024)


def score_finding(finding: Finding) -> Finding:
    score = BASE_BY_STATUS[finding.quantum_status]
    rationale = [f"base {BASE_BY_STATUS[finding.quantum_status]}: {finding.quantum_status} "
                 f"({finding.algorithm})"]

    if finding.hndl_exposure and finding.quantum_status == "vulnerable":
        score += HNDL_BONUS
        rationale.append(f"+{HNDL_BONUS}: harvest-now-decrypt-later exposure - confidentiality "
                         "data captured today can be stored and decrypted once a large quantum "
                         "computer exists")
    if finding.category == "dependency":
        score += DEPENDENCY_BONUS
        rationale.append(f"+{DEPENDENCY_BONUS}: pulled in as a pinned dependency")
    if finding.severity == "critical":
        score += WEAK_KEY_BONUS
        rationale.append(f"+{WEAK_KEY_BONUS}: weak even by classical standards")

    finding.priority = min(score, 100)
    finding.rationale = rationale
    return finding


def score_all(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        score_finding(f)
    return sorted(findings, key=lambda f: (-f.priority, f.file_path, f.line))


def band(priority: int) -> str:
    if priority >= 80:
        return "migrate-first"
    if priority >= 60:
        return "high"
    if priority >= 40:
        return "medium"
    return "monitor"
