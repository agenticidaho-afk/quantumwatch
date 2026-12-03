# QuantumWatch

**An Agentic Idaho research project — v0.1.0 development preview**

QuantumWatch checks whether an authorized public TLS endpoint can establish a TLS 1.3 connection using the X25519MLKEM768 hybrid key exchange. It compares this with a classical X25519 handshake and records evidence in a JSON report. Free local use, no API keys, accounts, telemetry or AI inference required.

## Quick start

Requirements: Python 3.10+ and an OpenSSL 3.5+ executable on PATH with X25519MLKEM768 enabled. Windows users can use WSL with an appropriate OpenSSL version. No Python packages required.

```sh
openssl version
openssl list -tls1_3 -tls-groups
python quantumwatch.py YOUR-AUTHORIZED-DOMAIN --authorized --output report.json
python -m unittest discover -s tests -v
```

Use only systems you own or have permission to test. The CLI performs two sequential TLS handshakes on TCP port 443, with a 12-second timeout per OpenSSL invocation. It verifies the certificate trust chain and hostname using the local OpenSSL trust store. No HTTP requests, credential submission, exploitation, bulk scanning or source-code upload. DNS queries and ordinary TLS handshake traffic reach network infrastructure and the target.

## Interpretation

- `demonstrated`: OpenSSL exited successfully, reported TLS 1.3, verified the certificate and hostname, and reported the requested negotiated group.
- `inconclusive`: insufficient evidence. Network failures, trust-store issues and unsupported groups can all produce this result. It does not prove the server lacks support.
- Exit status 0: hybrid key establishment demonstrated. 1: not demonstrated. 2: invalid arguments or unavailable required local capability.
- `handshake_signature_type` is the TLS peer handshake signature, not the X.509 certificate signature algorithm.

This is a narrow capability test, not a vulnerability scanner, security score, quantum-safe certification or compliance assessment. A hybrid handshake does not establish quantum-resistant authentication, origin TLS, application cryptography or stored-data protection. Results apply only to the endpoint and time tested.

## Engineering status

Development preview, not a production release. Parser tests and real loopback tests are included. The first attempt at agenticidaho.com from the development environment was inconclusive because DNS resolution failed. See docs/VALIDATION.md for the test record.

## Roadmap

1. Reproducible public endpoint test and certificate-chain inventory.
2. Human-readable HTML/Markdown export with evidence and prioritized next steps.
3. Local repository inventory for authorized code, with no source uploads.
4. Optional authorized edge/origin comparison and CI monitoring.
5. Optional AI explanation, kept separate from measured facts.

## References

- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- OpenSSL 3.5 s_client: https://docs.openssl.org/3.5/man1/openssl-s_client/

Apache-2.0 license. Working project name; no trademark clearance is claimed. No affiliation with Cloudflare, NIST or OpenSSL.

https://agenticidaho.com/
