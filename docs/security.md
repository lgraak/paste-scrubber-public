# Security model and limitations

## What "no intentional persistence" means

Paste Scrubber has no database, saved scans, scan history, backend sessions,
persistent browser storage, submitted-content files, or persistent Compose
volume. The browser owns the working buffer for the current page. The backend
processes an individual request and returns finding metadata without logging
submitted text or excerpts. Destroy and refresh return the application page to
an empty state.

This is an application design property, not forensic zeroization. Submitted
text can exist transiently in browser and process memory, network buffers, RAM,
or swap. Text copied onward can remain in operating-system or third-party
clipboard history. Unrelated browser, operating-system, container-runtime,
hypervisor, endpoint-security, crash-reporting, or diagnostic systems are
outside the application's controlled boundary.

## Detection limits

- Secret scanners can have false negatives and false positives.
- Zero findings does not guarantee that text is safe.
- Context findings are advisory and intentionally conservative.
- Users remain responsible for reviewing the original text and deciding what
  may leave their environment.
- Obfuscated, encoded, fragmented, novel, or semantically sensitive values may
  not match a detector.

The primary Gitleaks helper fails closed. Supplemental detectors cannot turn a
primary-scanner failure into a clean result. Findings use exact ranges in the
unchanged canonical source; Paste Scrubber does not parse or reserialize the
input.

Request receipt is also bounded: the existing encoded-size limit is enforced
while streaming, and one 60-second deadline covers receipt of the complete
body. A timeout returns content-free HTTP 408 and closes the connection.

## Deployment limits

The public Compose file binds to localhost and applies common container
hardening without persistent mounts. Docker Desktop and ordinary Compose
installations support these controls; platform-specific enforcement remains a
property of the user's Docker engine and host. The default package does not
configure authentication, TLS, a reverse proxy, a firewall, or LAN/public
exposure. Anyone changing the bind address owns those controls and the new
trust boundary.
