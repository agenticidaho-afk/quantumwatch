# Validation record — December 3, 2026

Local command: `python -m unittest discover -s tests -v`

Result: 5 test methods passed; no skips or failures, including real loopback OpenSSL TLS 1.3 handshakes with a temporary explicitly trusted localhost certificate.

| Server groups | Client group | Result |
|---|---|---|
| X25519 + X25519MLKEM768 | X25519 | Demonstrated |
| X25519 + X25519MLKEM768 | X25519MLKEM768 | Demonstrated |
| X25519 only | X25519MLKEM768 | Inconclusive |

Positive cases reported a classical RSA-PSS handshake signature. Hybrid key establishment does not imply quantum-resistant authentication. Other tests cover hostname normalization, malformed targets, and rejection of insufficient evidence.

The initial authorized public test of agenticidaho.com failed at DNS resolution in the development runtime. No public endpoint capability is established.

Outstanding: GitHub CI reproduction, authorized public test, platform trust-store differences, certificate-chain inventory and report usability. No production-readiness certification is claimed. Temporary test keys are not distributed.
