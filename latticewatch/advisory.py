"""Migration guidance per crypto category, mapped to the NIST PQC standards.

Standards referenced (approved 13 August 2024):
  - FIPS 203  ML-KEM  (key establishment, derived from CRYSTALS-Kyber)
  - FIPS 204  ML-DSA  (digital signatures, derived from CRYSTALS-Dilithium)
  - FIPS 205  SLH-DSA (stateless hash-based signatures, derived from SPHINCS+)
Sources: https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips
         https://csrc.nist.gov/Projects/post-quantum-cryptography/
"""

CATEGORY_ADVISORY = {
    "key-exchange": {
        "replacement": "ML-KEM (FIPS 203), deployed in hybrid mode with X25519 during transition",
        "standard": "FIPS 203",
        "note": ("Key exchange is the most urgent class: an attacker can record TLS handshakes "
                 "today and decrypt them on Q-day (harvest now, decrypt later). Hybrid key "
                 "exchange (classical + ML-KEM) is the common migration step."),
    },
    "asymmetric-encryption": {
        "replacement": "ML-KEM (FIPS 203) for key encapsulation",
        "standard": "FIPS 203",
        "note": "RSA/ElGamal encryption falls to Shor's algorithm; replace with a KEM-based flow.",
    },
    "signature": {
        "replacement": "ML-DSA (FIPS 204) as the default; SLH-DSA (FIPS 205) where a hash-based fallback is wanted",
        "standard": "FIPS 204 / FIPS 205",
        "note": ("Signatures are only forgeable once a large quantum computer exists, so the "
                 "deadline is less urgent than key exchange - but long-lived signatures "
                 "(firmware, roots of trust, document signing) should move first."),
    },
    "hash": {
        "replacement": "SHA-256 or stronger; SHA-384 where a larger margin is wanted",
        "standard": "FIPS 180-4",
        "note": ("Grover's algorithm halves the effective security of hashes. 256-bit and above "
                 "keeps a comfortable margin; MD5 and SHA-1 are broken classically and must go now."),
    },
    "symmetric": {
        "replacement": "AES-256-GCM",
        "standard": "FIPS 197",
        "note": ("Grover's algorithm halves effective key length: AES-128 drops to ~64-bit security "
                 "against a quantum attacker, so AES-256 is the target. DES/3DES/RC4 are broken "
                 "classically."),
    },
    "protocol": {
        "replacement": "TLS 1.3 with hybrid post-quantum key exchange (X25519 + ML-KEM)",
        "standard": "FIPS 203",
        "note": ("Protocol-level settings decide which algorithms are actually negotiated. "
                 "Audit TLS and SSH configuration, not just library calls."),
    },
    "dependency": {
        "replacement": "Upgrade to a release that uses PQC or is flagged for migration",
        "standard": "FIPS 203 / 204 / 205",
        "note": ("A cryptographic bill of materials (CBOM) starts with knowing which pinned "
                 "dependencies drag vulnerable crypto into the build."),
    },
}

NIST_ANNOUNCEMENT_URL = ("https://www.nist.gov/news-events/news/2024/08/"
                         "announcing-approval-three-federal-information-processing-standards-fips")
NIST_PQC_PROJECT_URL = "https://csrc.nist.gov/Projects/post-quantum-cryptography/"
