# QuantumWatch

**Agentic Idaho — independent V1 public preview**

QuantumWatch checks whether an authorized public HTTPS endpoint can establish TLS 1.3 using the X25519MLKEM768 hybrid key exchange. A separate X25519 probe checks classical compatibility. It records the observed evidence in JSON. Local assessments need no account, API key, AI inference or paid service.

**Website report viewer:** https://agenticidaho.com/projects/quantumwatch/ — enter an authorized website address to prepare the local command, then open the resulting JSON file in your browser for a migration checklist. Reports are processed locally by the viewer, not uploaded. This is not a hosted scanner.

## Quick start

Download the source ZIP, extract it, and open a terminal in the extracted folder. Python 3.10+ and OpenSSL 3.5+ with the hybrid group enabled are required. No Python packages are needed. Native Windows and macOS full handshake and GUI validation remain incomplete; use a suitable Linux/WSL environment if necessary.

```sh
python --version
openssl version
openssl list -tls1_3 -tls-groups
python quantumwatch.py YOUR-AUTHORIZED-DOMAIN --authorized --output report.json
```

Use a new output filename for each run. For the experimental desktop GUI, run `python desktop.py` (requires Tkinter). Optional certificate inventory (`--certificates`, also collected by the GUI) is experimental and not a reconstructed authenticated trust chain. Treat its details as preliminary; verify independently before operational or compliance decisions.

Use only systems you own or have permission to test. The default CLI performs two TLS handshakes on TCP 443, each with bounded runtime and diagnostic output. OpenSSL verifies the hostname and certificates using its configured trust store. DNS queries and TLS traffic reach the target and network infrastructure. The default probes do not send HTTP requests or upload source code.

## Interpretation

- Demonstrated: the requested group, TLS 1.3 and successful hostname/certificate verification were observed.
- Inconclusive: insufficient evidence. Network, local OpenSSL and trust-store failures can cause this result; it does not establish that support is absent.
- Exit code 0: hybrid demonstrated; 1: not demonstrated; 2: invalid inputs or local/runtime failure.
- Handshake signature type is not the X.509 certificate signature algorithm.
- Hybrid key establishment does not establish quantum-resistant authentication, origin TLS, application cryptography, stored-data protection or compliance.

## Validation and release scope

[December 4, 2026 validation](https://github.com/agenticidaho-afk/quantumwatch/actions/runs/47325780747): Linux 22 tests passed; Windows and macOS portability suites passed. The Linux live assessment of agenticidaho.com demonstrated both X25519 and X25519MLKEM768 with verified endpoint identity (11:30 UTC). Results apply only to that endpoint and timestamp. No independent security audit, full native desktop compatibility or formal compliance certification is claimed.

[Browser viewer validation](https://github.com/agenticidaho-afk/agentic-idaho-website/actions/runs/47326000627): website production build and report-parser tests passed.

The experimental Radar-backed Worker is paused pending business-use licensing clarification and live validation. Its source and tests are retained. Radar's published API data license is CC BY-NC 4.0 (https://radar.cloudflare.com/about). The local engine and report viewer do not use Radar data. Do not re-enable hosted Radar assessments without appropriate permission and deployed end-to-end testing.

## Roadmap

1. Independent endpoint checks and local report interpretation (public preview).
2. Installation-free hosted independent assessments, subject to authorized targets, safe network isolation, provider terms and cost controls.
3. Harden certificate inventory and add authorized origin comparison.
4. Local cryptographic dependency inventory, platform-specific remediation and migration tracking.

## References

- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- OpenSSL 3.5 s_client: https://docs.openssl.org/3.5/man1/openssl-s_client/

Apache-2.0 license for QuantumWatch code. Working project name; no trademark clearance is claimed. No affiliation with Cloudflare, NIST or OpenSSL.
