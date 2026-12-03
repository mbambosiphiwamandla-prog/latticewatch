"""Synthetic sample application with intentionally outdated cryptography.

Every line here is planted so LatticeWatch has something to find during a demo
run. None of this is real application code and none of it should ever run.
"""

import hashlib
import ssl

from cryptography.hazmat.primitives.asymmetric import ec, rsa

# planted: RSA key generation (LW-PY-001)
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# planted: ECDSA key generation (LW-PY-002)
ec_key = ec.generate_private_key(ec.SECP256R1())

# planted: MD5 and SHA-1 (LW-PY-004, LW-PY-005)
password_fingerprint = hashlib.md5(b"hunter2").hexdigest()
legacy_checksum = hashlib.sha1(b"payload").hexdigest()

# planted: legacy TLS (LW-PY-008)
context = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
