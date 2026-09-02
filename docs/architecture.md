# Architecture

Paste Scrubber is deliberately small:

```text
Browser working buffer
        |
        | POST /api/scan (bounded complete text)
        v
Stateless FastAPI boundary
        |
        +--> one-shot Gitleaks v8.30.1 helper (primary Tier 1)
        +--> supplemental Tier 1 detectors
        +--> Tier 2 context detectors
        |
        v
Content-free finding metadata with exact UTF-16 ranges
```

The browser buffer is the canonical source. Scanning never parses,
pretty-prints, normalizes, or reserializes the submitted text. Findings refer
to half-open UTF-16 ranges in that original buffer, matching browser indexing.

The backend retains no scan history or user session state. Static frontend
assets are packaged with the application. Normal scanning requires no runtime
network access, database, queue, cache, cloud API, remote asset, or persistent
volume.

The API applies the existing encoded-size bound while receiving the stream and
one 60-second elapsed deadline to receipt of the complete body. An incomplete
body receives a content-free HTTP 408 with `Connection: close`; scanning never
starts on partial input. The deadline does not buffer submitted content to disk
or alter the canonical source.

The primary scanner is a small Go helper embedding the pinned upstream
Gitleaks v8.30.1 rule corpus. It receives one bounded complete UTF-8 buffer on
stdin and emits schema-versioned numeric ranges and static rule identifiers.
It does not use submitted-content temporary files or a Gitleaks report file.
The Python parent bounds concurrency, queue time, runtime, output, and finding
work, validates every result and range, and fails closed.

The v1.0.3 Compose coverage correction extends the same owned rule at two
bounded grammar points. After indentation, one optional list-item marker may
precede an otherwise valid equals/colon assignment. A complete terminal `pass`
segment is credential-bearing, so `DATABASE_PASS`, `DB_PASS`,
`IPAM_DATABASE_PASS`, and `SMTP_PASS` are supported without treating
`PASS_COUNT`, `PASS_THROUGH`, `BYPASS_MODE`, policy/length metadata, or an
embedded `pass` substring as a credential. Interpolation references beginning
`${` remain suppressed. The value captures, exact-span reconstruction,
Strategy B, upstream corpus, helper protocol, limits, and trust boundaries do
not change; this remains a line-oriented source-text rule, not a YAML parser.

The public container is multi-stage, non-root, and contains the helper's
required upstream Gitleaks license. The default Compose boundary publishes the
application only on `127.0.0.1:8080` with no persistent mounts.
