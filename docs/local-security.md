# Local demonstration security

The existing fictional account selector remains the sign-in flow. No real registration or MFA is required.

## Demonstration

Start the unified FastAPI server, sign in as City network administrator, and scroll to Security monitoring above Activity history. Click Check security & audit integrity. Generate fictional security events adds clearly labelled examples without modifying hospital capacity, cases or planning settings. Repeating this produces threshold alerts (five events of the same category in five minutes). Observed and simulated events are counted separately.

## Protections

- Server-side administrator authorization protects security summary and sample generation.
- Failed authentication, denied access and validation rejection are recorded as categories and timestamps only. No request bodies, submitted identities, credentials, IP addresses or patient descriptions are retained in telemetry. The latest 1,000 events are retained.
- Login allows 20 attempts per client address per rolling minute, with HTTP 429 and Retry-After. State is bounded and process-local; restarting clears it. This is not a distributed or proxy-aware production control.
- Existing audit entries receive a SHA-256 hash chain on initialization. New application audit writes extend it within their transaction. Verification compares stored records and links, detecting edits or missing entries while the independent chain remains intact.
- The chain is not signed or anchored externally. An attacker who can rewrite both tables can rebuild it; deleting a suffix from both tables is also not detectable. Migration does not prove the authenticity of earlier records.
- Responses include nosniff, frame denial and same-origin referrer headers.

No real hospital systems or external security services are connected. The existing case privacy filter remains independent; this panel does not claim universal PII detection or production security certification.
