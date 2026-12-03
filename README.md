# LatticeWatch

**Post-quantum cryptography migration auditor.** LatticeWatch scans source code,
configuration, and dependency manifests for cryptography that a large quantum
computer would break or weaken, then maps every finding to the NIST
post-quantum standards it should migrate to.

I built this as a learning project while studying cybersecurity (I hold the
ISC2 Certified in Cybersecurity). It runs on synthetic fixtures; it has never
been used in a production environment.

## Why this matters

Today's public-key cryptography (RSA, DSA, Diffie-Hellman, ECDSA, ECDH) falls
to Shor's algorithm once a cryptographically relevant quantum computer exists.
An attacker does not need to wait: encrypted traffic recorded **today** can be
stored and decrypted later ("harvest now, decrypt later"). That is why NSA and
CISA advise starting the migration to post-quantum cryptography (PQC) now.

In August 2024 NIST approved the first three PQC standards:

| Standard | Algorithm | Replaces |
| --- | --- | --- |
| FIPS 203 | ML-KEM (from CRYSTALS-Kyber) | RSA / DH / ECDH key establishment |
| FIPS 204 | ML-DSA (from CRYSTALS-Dilithium) | RSA / DSA / ECDSA signatures |
| FIPS 205 | SLH-DSA (from SPHINCS+) | Hash-based signature fallback |

Sources:
- <https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips>
- <https://csrc.nist.gov/Projects/post-quantum-cryptography/>

## What it detects

33 rules across 7 rule packs, all defined as JSON (detection-as-code):

- **Python** (`cryptography`, `hashlib`, `ssl`, PyCrypto): RSA/EC/DSA/Ed25519 key
  generation, MD5/SHA-1, DES/3DES, AES-128, legacy TLS versions
- **JavaScript/TypeScript** (Node `crypto`, WebCrypto, TLS options, JWT pins)
- **Java/Kotlin** (`javax.crypto`, `java.security`, `SSLContext`)
- **Go** (`crypto/rsa`, `crypto/ecdsa`, `md5`/`sha1`, `rc4`/`des`, `tls.Config`)
- **C/C++ OpenSSL APIs** (`RSA_*`, `EC_KEY_*`, `EVP_md5`, ...)
- **Server configuration**: nginx, Apache, OpenSSH, cipher-suite strings
- **Dependency manifests**: `requirements.txt`, `package.json`, `pom.xml`
  (the start of a cryptography bill of materials, CBOM)

Every finding is classified by quantum status:

- **broken** - classically broken already (MD5, SHA-1, DES, RC4, export ciphers)
- **vulnerable** - falls to Shor's algorithm (RSA, DSA, DH, ECDSA, ECDH, EdDSA)
- **weakened** - loses margin to Grover's algorithm (AES-128)

## Priority scoring

Each finding gets an explainable 0-100 migration priority:

```
base by quantum status (broken 80 / vulnerable 65 / weakened 40)
+ 15 harvest-now-decrypt-later exposure (confidentiality data captured today)
+ 5  pinned dependency (pulled in transitively)
+ 10 weak even by classical standards (critical severity)
```

Bands: **migrate-first** (80+), **high** (60+), **medium** (40+), **monitor**.
The report carries the full rationale for every score - no opaque numbers.

## Usage

No dependencies beyond Python 3.11+ (standard library only).

```bash
# scan a directory, JSON to stdout
python -m latticewatch scan path/to/code

# SARIF for GitHub code scanning
python -m latticewatch scan path/to/code --format sarif -o results.sarif

# HTML report for humans
python -m latticewatch scan path/to/code --format html -o report.html

# everything at once
python -m latticewatch scan path/to/code --format all -o out/

# try it on the bundled synthetic fixture
python -m latticewatch scan examples/vulnerable_app
```

## Example output

```
LatticeWatch: 15 findings in examples/vulnerable_app (high: 9, medium: 3, migrate-first: 3)
```

Each JSON finding includes the rule, file, line, matched text, quantum status,
CWE references, the NIST-standard migration target, and the priority rationale.

## Project layout

```
latticewatch/       scanner package (stdlib only)
  scanner.py        directory walker + rule engine
  scoring.py        explainable priority engine
  advisory.py       per-category PQC migration guidance
  report/           JSON, SARIF 2.1.0 and HTML renderers
rules/              33 JSON detection rules in 7 packs
examples/           synthetic vulnerable app (demo fixture)
tests/              unittest suite
```

## Limitations

- Regex-based static analysis: it finds known call shapes, not data flow. It
  will miss crypto hidden behind wrappers and can flag test fixtures.
- Quantum-vulnerability timelines are uncertain; the priority model encodes
  the harvest-now-decrypt-later logic, not a prediction of Q-day.
- Detection only - it does not rewrite code.

## Roadmap

- CycloneDX CBOM output format
- More ecosystems: Rust, .NET, Ruby, Kubernetes manifests
- Optional taint hints (key sizes parsed from arguments, e.g. RSA-1024)

## Disclaimer

A learning project for portfolio purposes. The example application under
`examples/` is synthetic and intentionally insecure.

## License

MIT - see [LICENSE](LICENSE).
