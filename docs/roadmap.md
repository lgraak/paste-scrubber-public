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
v1.0.2.

## Other planned work

- favicon and application-icon integration;
- public packaging and documentation improvements;
- detector improvements justified by real-world evidence; and
- periodic review of pinned Gitleaks releases and rule-corpus changes.

Dependency updates are not automatic. Any Gitleaks change requires explicit
compatibility validation for exact spans, rule semantics, false positives,
performance, containment, and no-persistence behavior.
