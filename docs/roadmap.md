# Roadmap

## Verified browser-only secret redaction

Future redaction is intended to derive a separate sanitized buffer without
changing the original canonical paste:

```text
Original canonical paste
        |
        +--> Scan
        |
        +--> exact Tier 1 spans
                  |
                  v
          derived sanitized buffer
                  |
                  v
          automatic verification scan
                  |
                  v
                Copy
```

The design must keep the derived buffer in browser memory only, merge
overlapping secret spans, leave Tier 2 context visible by default, rescan the
sanitized copy before declaring it ready, clear both buffers on Destroy, and
avoid parse/reserialize transformations. This is future work and is not part of
v1.0.2 or the v1.0.3 security-correction candidate.

## v1.0.3 security-correction candidate

The local source candidate bounds complete request-body receipt and changes the
release workflow to accept the exact multi-architecture candidate digest before
promoting a friendly version tag, attesting it, or creating a GitHub Release.
It also corrects the owned rule for Docker Compose list-form environment
assignments and terminal `PASS` credential segments without adding a YAML
parser. The original candidate was paused after the real-world miss; this
bounded correction remains unpublished and undeployed pending full validation.

## Other planned work

- favicon and application-icon integration;
- public packaging and documentation improvements;
- detector improvements justified by real-world evidence; and
- periodic review of pinned Gitleaks releases and rule-corpus changes.

Dependency updates are not automatic. Any Gitleaks change requires explicit
compatibility validation for exact spans, rule semantics, false positives,
performance, containment, and no-persistence behavior.
