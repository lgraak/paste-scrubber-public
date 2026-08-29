# Security policy

## Reporting a vulnerability

Do not report suspected vulnerabilities in public GitHub Issues and do not
include real secrets, sensitive text, or private infrastructure details in a
public report.

Use GitHub Private Vulnerability Reporting for this repository:

1. Open the repository's **Security** tab.
2. Open **Advisories**.
3. Select **Report a vulnerability**.

Use only synthetic or sanitized examples. No personal security-contact email
is published for this project.

## Security boundary

Paste Scrubber is a local review aid, not a guarantee that text is safe. It
uses a fail-closed primary secret scanner, supplemental secret detectors, and
advisory context detectors. The browser holds the canonical working text; the
backend processes one bounded request without scan history or session state.
The default Compose deployment is localhost-only, read-only, non-root,
capability-free, mount-free, and resource-bounded.

Secret scanners can produce false positives and false negatives. The project
does not claim forensic zeroization of RAM, swap, clipboard history, browser or
operating-system diagnostics, or infrastructure outside the application
boundary. See [docs/security.md](docs/security.md) and
[docs/threat-model.md](docs/threat-model.md) for details.
