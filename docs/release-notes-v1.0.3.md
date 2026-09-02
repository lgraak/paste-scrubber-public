# Paste Scrubber v1.0.3

This security-correction release:

- bounds complete request-body receipt to 60 seconds and closes timed-out
  connections with a content-free HTTP 408 response;
- preserves the existing encoded request-size limit, canonical source,
  fail-closed scanner behavior, and no-intentional-persistence contract;
- adds hostile-input and slow-client regression coverage;
- detects literal low-entropy secrets assigned through Docker Compose mapping
  or list-form environment entries, including terminal `PASSWORD` and `PASS`
  key segments, while preserving exact source ranges and metadata negatives;
- accepts both linux/amd64 and linux/arm64 against one immutable candidate
  manifest digest before promoting the friendly version tag; and
- pins the Gitleaks v8.30.1 CI container to its verified manifest digest.

Redaction, HSTS configuration, rate limiting, and production deployment are
not part of this release correction.
