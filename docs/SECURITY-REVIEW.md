# Security review — December 3, 2026

This is a first-party engineering review, not independent external assurance or certification.

## Scope and trust model

A local CLI performs two authorized TLS handshakes using the installed OpenSSL executable and local trust store. The user controls the execution environment and output path. A remote endpoint controls its handshake and application bytes. The tool is not a hosted service; do not expose it as an unauthenticated scanning API.

## Findings and remediation

- Ambiguous hostname syntax and alternate numeric addresses: reject malformed or numeric inputs; regression tests added. DNS names can still resolve to internal addresses; authorization is required and this is not an SSRF boundary.
- Contradictory diagnostic fields: fail closed on duplicate/conflicting protocol, group or verification fields and recognized verification errors.
- Remote application data: discard s_client stdout; interpret only diagnostic stderr. OpenSSL is trusted; diagnostics are not a cryptographic attestation.
- Existing output files: exclusive creation prevents accidental replacement, including existing symlinks. Do not write reports into untrusted directories. Interrupted writes can leave partial files.
- Diagnostic resource consumption: new process runner caps combined retained diagnostics at 65,536 bytes; terminates on overflow or deadline. Tests use local subprocess floods and stalls, not attacks on live endpoints. Native TLS resource use inside OpenSSL is not yet independently bounded or benchmarked.
- CI: read-only permissions, no persisted checkout credentials, job time limits. Public endpoint checks run only on main pushes or manual dispatch. Third-party actions and container tags remain mutable; pin verified revisions before stable release.

## Verified evidence

GitHub run 47217468192: 12 tests passed on Linux/OpenSSL 3.5.9. Real valid, wrong-hostname, untrusted and expired-at-verification certificate cases passed. agenticidaho.com negotiated both X25519 and X25519MLKEM768 with certificate verification and classical ECDSA handshake authentication. Public result applies to the endpoint and time tested only.

https://github.com/agenticidaho-afk/quantumwatch/actions/runs/47217468192

## Open review items

- Windows and macOS process and parser tests are configured; native OpenSSL 3.5+ end-to-end TLS validation remains separate.
- DNS/address consistency, certificate chain algorithms, diagnostic escaping and provenance, resource usage inside OpenSSL, executable and trust-store provenance, interrupted output writes and CI dependency pinning.
- External reviewer should independently reproduce tests, challenge parser assumptions, evaluate resource limits and verify documented claims. No independent reviewer has signed off. Do not represent this document as an audit certificate.

For suspected security defects, contact security-sensitive findings privately at contact@agenticidaho.com; avoid posting credentials or sensitive endpoint evidence publicly.
