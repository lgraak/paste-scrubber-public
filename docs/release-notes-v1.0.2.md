# Paste Scrubber v1.0.2

Paste Scrubber is a local, self-hosted review boundary for text before it is
pasted into an external destination.

This first public release provides:

- Gitleaks v8.30.1-backed complete-buffer secret scanning;
- a narrow owned secret-assignment rule with eight-digit dated-key support;
- supplemental secret detectors and separate context warnings;
- exact browser UTF-16 finding ranges without rewriting source text;
- fail-closed primary-scanner behavior;
- no intentional submitted-content persistence;
- a hardened, localhost-only Docker Compose deployment; and
- published `linux/amd64` and `linux/arm64` images.

Install with the repository's [Quick start](../README.md#quick-start).

Secret scanners can produce false positives and false negatives. A scan with
zero findings does not prove the text contains no secrets. Review the original
text before copying it onward. See the [security model](security.md) and
[vulnerability reporting policy](../SECURITY.md).
