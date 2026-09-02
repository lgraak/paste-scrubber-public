# How scanning works

People increasingly paste terminal output, logs, configuration, command
results, and troubleshooting information into external tools and AI
assistants. Paste Scrubber provides a local review boundary before that step.

## Scan path

1. The browser keeps the original paste as the canonical working buffer.
2. An explicit Scan action sends the complete bounded buffer to the local API.
   The complete encoded body must arrive within 60 seconds; partial input is
   rejected content-free and is never scanned.
3. The pinned Gitleaks v8.30.1 corpus scans the whole buffer in one helper
   invocation. A Paste Scrubber-owned generic secret-assignment rule adds
   narrow coverage for strongly secret-bearing identifiers, including an
   optional eight-digit dated suffix, Docker Compose list-form assignments,
   and complete terminal `PASS` credential segments.
4. Supplemental custom Tier 1 detectors add high-confidence secret shapes.
5. Tier 2 detectors report advisory context such as addresses, domains, and
   paths.
6. The API returns content-free metadata: severity, rule identifier, and exact
   browser UTF-16 ranges. The original text remains unchanged.

The helper is one-shot and pipe-based. It does not use Gitleaks CLI stdin
fragmentation, submitted-content temporary files, or report files. Archive and
recursive decoding are disabled. Process time, concurrency, output, finding
count, and range validation are bounded. A helper failure, timeout, malformed
result, or invalid span makes the scan fail closed rather than look clean.

Paste Scrubber does not parse and regenerate YAML, JSON, logs, or any other
format. Characters outside future explicitly approved replacement spans must
remain byte-for-byte and browser-character-for-browser-character unchanged.
The current v1.0.2 release scans and reviews; it does not perform redaction.
The unpublished v1.0.3 security-correction candidate preserves that boundary.
