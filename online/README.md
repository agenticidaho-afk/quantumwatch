# Experimental hosted Radar pilot — paused

The Cloudflare Worker and its protected API route were deployed for research testing. Repository configuration now requests ENABLED=false. The public V1 preview uses an independent local engine and a browser report viewer instead.

Radar API data is licensed CC BY-NC 4.0: https://radar.cloudflare.com/about. Obtain suitable permission for the intended business use before enabling the hosted service. General Radar documentation and endpoint-specific permission documentation may differ; verify the dedicated read-only token using official guidance.

Controls retained: Turnstile server-side verification, exact hostname allowlist, 500 admissions/day, 10 admissions/IP/hour, 100 upstream attempts/day, 3 assessments/IP/hour, 3 concurrent leases, 24h cache, no retries, bounded response sizes, timeouts and failure breaker. Workers Free and separate edge-level rate limiting must remain in place; no paid upgrade authorized. No public arbitrary-domain scanning.

Run `node --test online/worker.test.mjs online/gate.test.mjs` for simulated validation. Production negative tests returned 400 for missing authorization and 403 for an invalid verification token. Successful live Radar assessment, positive human-verified flow, production cache validation and public-domain authorization remain unverified. Do not treat mock tests as live evidence.

Before reactivation: obtain licensing clearance, verify exact runtime configuration and credential scope, run the positive flow and cached repeat, test production failure handling, and review authorized-domain enrollment. Keep secrets encrypted and never commit them.
