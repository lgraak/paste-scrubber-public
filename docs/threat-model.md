# Threat model

## Assets

- submitted text and anything it may reveal;
- finding locations and classifications;
- the user's decision about what to copy onward; and
- detector integrity and availability.

## Trust boundaries

The browser page, local HTTP request, Python API process, and one-shot Gitleaks
helper are separate processing boundaries. Docker and the host operating
system are outside the application. Any AI assistant, issue tracker, email,
chat, or other destination is outside the trusted review boundary.

## Primary risks and controls

| Risk | Control |
| --- | --- |
| A secret is missed | Pinned upstream Gitleaks corpus, narrow owned and supplemental rules, explicit limitations, user review. |
| A scanner failure looks clean | Primary helper is mandatory and fail closed. |
| Findings point at the wrong text | Complete-buffer scanning plus validated UTF-8 to browser UTF-16 ranges. |
| Scanning changes source | Browser buffer remains canonical; no parse/reserialize path. |
| Submitted text is persisted | No database, session state, content files, persistent browser APIs, or data volume; content-free logging. |
| Resource exhaustion | Bounded input and a 60-second complete-body deadline, plus bounded findings, queue, processes, scanner time, stdout, stderr, memory, CPU, and PIDs. |
| Runtime escape or host modification | Non-root image, read-only filesystem, all capabilities dropped, no-new-privileges, no mounts. |
| Accidental network exposure | Compose binds only to `127.0.0.1` by default. |

The v1.0.3 Compose coverage correction adds no parser, input source, or trust
boundary. It accepts one optional indentation-following list marker before an
otherwise valid assignment and recognizes `pass` only as a complete terminal
credential-bearing key segment. RE2 remains linear-time, input and finding work
remain bounded, and the value capture groups and Strategy B coordinates remain
unchanged. Arbitrary list contents, embedded `pass` substrings, policy/count/
length metadata, and `${...}` interpolation references remain negative. This
improves advisory recall for literal low-entropy Compose secrets without
claiming complete structured-text detection.

## Residual risk

Detection is probabilistic and incomplete. A compromised browser, host,
container runtime, kernel, dependency, or local administrator can observe
process data. RAM, swap, clipboard history, crash dumps, and unrelated
diagnostics are not controlled or forensically erased by Paste Scrubber.
Changing the default bind address introduces new authentication, transport,
network-policy, and operational risks that this repository does not automate.

`rate limiting recommended as future hardening`. It is not required for this
candidate: localhost is the default, existing capacity and work limits remain,
and the body deadline bounds each admitted slow request. Correct per-client
limits behind reverse proxies require a trusted client-IP boundary and can
penalize NAT/shared clients, so they belong at a deliberately configured outer
proxy rather than in this release correction.
