# Gitleaks exact-span helper

This module provides Paste Scrubber's one-shot primary Tier 1 scanner. It pins
`github.com/zricethezav/gitleaks/v8` at `v8.30.1`, reads at most 262,144 valid
UTF-8 bytes from standard input, and scans the complete byte slice with the
unchanged embedded upstream configuration plus one Paste Scrubber-owned rule.

The helper does not use the Gitleaks CLI stdin reader, `sources.File`, a
configuration or ignore file, archive traversal, recursive decoding, a report,
a submitted-content temporary file, or a runtime download. It emits bounded,
schema-versioned JSON containing only the pinned version, static rule IDs,
counts, and zero-based half-open UTF-8 byte and browser UTF-16 ranges. It never
emits matches, secrets, source lines, descriptions, paths, or excerpts.

Exact spans are reconstructed from the untouched complete input using the
pinned rule regex and Gitleaks capture-selection semantics. Every selected
range is verified against the accepted in-memory finding. An unmatched or
unprovable range fails closed.

The owned `paste-scrubber-generic-secret-assignment` rule recognizes only
line-initial equals/colon assignments whose complete identifier ends in an
approved password, pass, passphrase, key, token, credential, or segmented
`*_secret` concept. It captures the exact plain or quoted single-line value
without an entropy floor. One optional `_[0-9]{8}` suffix is allowed after the
strong identifier. The digits are not calendar-validated; `_v2`, `_version2`,
arbitrary trailing identifiers, and broad metadata words are rejected. A
`vault_` prefix alone is not secret-bearing.

The v1.0.3 Compose correction permits one indentation-following `-` plus
whitespace only when it precedes an otherwise valid equals/colon assignment.
It also treats `pass` as a complete terminal credential-bearing key segment,
covering `DATABASE_PASS`, `DB_PASS`, `IPAM_DATABASE_PASS`, and `SMTP_PASS`.
Substring and trailing-metadata forms such as `BYPASS_MODE`, `PASS_COUNT`, and
`PASS_THROUGH` remain outside the grammar. Interpolation references beginning
`${` remain suppressed rather than being reported with a partial scalar span.
The grammar remains line-oriented and format-neutral; it does not parse YAML or
make arbitrary list items secret-bearing.

The owned rule's accepted regex-corpus SHA-256 is:

```text
baf9d9ac69feeaa7539c6884bc81406f03ba0945fbbbcb2a90219e089748b5c0
```

## Validation

```console
go mod verify
go test ./...
go vet ./...
go build -trimpath ./...
```

The Python parent independently limits helper concurrency, queue time,
execution time, stdout, stderr, total finding work, and validates the complete
schema and every span. Changing the Gitleaks version, module checksums, default
corpus, helper protocol, decode/archive policy, or owned rule invalidates the
compatibility evidence and requires focused review.

## Version lock and provenance

- module: `github.com/zricethezav/gitleaks/v8`
- version: `v8.30.1`
- tag source commit: `8d1f98c7967eb1e79cb44ac6241a124e145d2165`
- module sum: `h1:PmEvCfVI7ti9dV3s5aMZUY7sS2GxRvG3yzih7E+cS3w=`
- module-file sum: `h1:rTDwxRjufMKAkhTI/Mijd07nday1yOhf9qywjwz5Irw=`

The container build copies the required upstream Gitleaks license into the
runtime image at `/usr/share/doc/paste-scrubber/GITLEAKS-LICENSE`.
