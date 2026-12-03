"""LatticeWatch: post-quantum cryptography migration auditor.

Scans codebases and configuration for cryptography that a cryptographically
relevant quantum computer would break (Shor's algorithm: RSA, DSA, DH, ECDSA,
ECDH, EdDSA) or weaken (Grover's algorithm: short symmetric keys and hashes),
plus classically broken algorithms, and maps every finding to the NIST
post-quantum standards (FIPS 203 / 204 / 205) it should migrate to.
"""

__version__ = "1.0.0"
