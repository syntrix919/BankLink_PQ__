# BANKLINK-PQ EXTERNAL SECURITY TESTER

Standalone (stdlib-only) controlled test client. Run it **from the tester's
own computer** against the authorized staging server only:

```bash
python3 banklink_tester.py --target https://<staging-host> \
  --allow-host <staging-host> --confirm-authorization \
  --bank-a-pin <pin> --bank-b-pin <pin> --monitor-pin <pin> \
  --report external_test_report.json
```

Safety gates: explicit `--confirm-authorization`, hostname allowlist
(`--allow-host` or `BANKLINK_TESTER_ALLOWLIST`), HTTPS required (loopback
HTTP only with `--allow-insecure-local`). No destructive tests, no
denial-of-service, no credential theft, no third-party targets.

It verifies TLS server identity, health/probe, capture recording, missing/
invalid/tampered-session authentication, role authorization (403s), oversized
(413) and malformed input, Bank B SPKI pin publication, a legitimate synthetic
transfer, duplicate-offer reuse, replay, and tamper scenarios (modified
payload, bad signature, AES-GCM tag failure, wrong/missing/valid SPKI pin).
Results are labelled by their real origin (external tester requests are
recorded server-side with source IP in the Monitor dashboard) and written to
the JSON report. See `../STAGING.md`.
