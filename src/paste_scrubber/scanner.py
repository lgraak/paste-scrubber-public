from __future__ import annotations

from collections.abc import Sequence

from paste_scrubber.detectors import (
    AwsAccessKeyIdDetector,
    AzureDevOpsPatDetector,
    CANONICAL_UUID,
    DetectionLimitExceeded,
    Detector,
    DetectorFinding,
    EMAIL_ADDRESS,
    FQDN,
    FindingKind,
    GitHubPersonalAccessTokenDetector,
    GoogleApiKeyDetector,
    Ipv4ContextDetector,
    Ipv6ContextDetector,
    JwtDetector,
    MAC_ADDRESS,
    PemPrivateKeyHeaderDetector,
    PatternContextDetector,
    POSIX_PATH,
    UNC_PATH,
    WINDOWS_PATH,
    YamlSecretValueDetector,
)
from paste_scrubber.gitleaks_client import GitleaksClient
from paste_scrubber.offsets import build_utf16_offsets


DETECTORS: tuple[Detector, ...] = (
    PemPrivateKeyHeaderDetector(),
    GitHubPersonalAccessTokenDetector(),
    AwsAccessKeyIdDetector(),
    GoogleApiKeyDetector(),
    AzureDevOpsPatDetector(),
    JwtDetector(),
    YamlSecretValueDetector(),
    Ipv4ContextDetector("ipv4_rfc1918"),
    Ipv4ContextDetector("ipv4_loopback"),
    Ipv4ContextDetector("ipv4_link_local"),
    Ipv4ContextDetector("ipv4_shared"),
    Ipv4ContextDetector("ipv4_multicast"),
    Ipv4ContextDetector("ipv4_unspecified"),
    Ipv4ContextDetector("ipv4_documentation"),
    Ipv4ContextDetector("ipv4_global"),
    Ipv4ContextDetector("ipv4_special"),
    Ipv6ContextDetector("ipv6_unique_local"),
    Ipv6ContextDetector("ipv6_link_local"),
    Ipv6ContextDetector("ipv6_loopback"),
    Ipv6ContextDetector("ipv6_ipv4_mapped"),
    Ipv6ContextDetector("ipv6_multicast"),
    Ipv6ContextDetector("ipv6_unspecified"),
    Ipv6ContextDetector("ipv6_documentation"),
    Ipv6ContextDetector("ipv6_global"),
    Ipv6ContextDetector("ipv6_special"),
    PatternContextDetector("email_address", EMAIL_ADDRESS, "high"),
    PatternContextDetector("fqdn", FQDN, "medium"),
    PatternContextDetector("unc_path", UNC_PATH, "medium"),
    PatternContextDetector("windows_path", WINDOWS_PATH, "high"),
    PatternContextDetector("posix_path", POSIX_PATH, "medium"),
    PatternContextDetector("mac_address", MAC_ADDRESS, "high"),
    PatternContextDetector("uuid", CANONICAL_UUID, "high"),
)

CONTEXT_OVERLAP_PRIORITY: dict[FindingKind, int] = {
    "email_address": 0,
    "unc_path": 1,
    "windows_path": 2,
    "posix_path": 3,
    "mac_address": 4,
    "uuid": 5,
    "ipv6_unique_local": 6,
    "ipv6_link_local": 6,
    "ipv6_loopback": 6,
    "ipv6_ipv4_mapped": 6,
    "ipv6_multicast": 6,
    "ipv6_unspecified": 6,
    "ipv6_documentation": 6,
    "ipv6_global": 6,
    "ipv6_special": 6,
    "ipv4_rfc1918": 7,
    "ipv4_loopback": 7,
    "ipv4_link_local": 7,
    "ipv4_shared": 7,
    "ipv4_multicast": 7,
    "ipv4_unspecified": 7,
    "ipv4_documentation": 7,
    "ipv4_global": 7,
    "ipv4_special": 7,
    "fqdn": 8,
}


def _registered_finding_kinds(detectors: Sequence[Detector]) -> frozenset[FindingKind]:
    kinds = tuple(detector.metadata.name for detector in detectors)
    if len(kinds) != len(set(kinds)):
        raise ValueError("detector names must be unique")
    return frozenset(kinds)


REGISTERED_FINDING_KINDS = _registered_finding_kinds(DETECTORS)
REGISTERED_FINDING_SEVERITIES = {
    detector.metadata.name: (
        "high" if detector.metadata.category == "secret" else "informational"
    )
    for detector in DETECTORS
}

GITLEAKS_CLIENT = GitleaksClient()
OWNED_GITLEAKS_ASSIGNMENT_RULE = "paste-scrubber-generic-secret-assignment"
MAX_SCAN_FINDINGS = 8_192


class ScanCapacityError(Exception):
    """The request exceeded the shared content-free finding budget."""


def _merge_intervals(
    intervals: Sequence[tuple[int, int]],
) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _select_context(
    candidates: Sequence[DetectorFinding],
    secrets: Sequence[DetectorFinding],
) -> list[DetectorFinding]:
    blocked = _merge_intervals(
        tuple((finding["start"], finding["end"]) for finding in secrets)
    )
    selected: list[DetectorFinding] = []

    priorities = sorted(
        {CONTEXT_OVERLAP_PRIORITY[item["kind"]] for item in candidates}
    )
    for priority in priorities:
        batch = [
            item
            for item in candidates
            if CONTEXT_OVERLAP_PRIORITY[item["kind"]] == priority
        ]
        accepted: list[DetectorFinding] = []
        blocked_index = 0
        last_accepted_end = -1
        for candidate in batch:
            while (
                blocked_index < len(blocked)
                and blocked[blocked_index][1] <= candidate["start"]
            ):
                blocked_index += 1
            if (
                blocked_index < len(blocked)
                and blocked[blocked_index][0] < candidate["end"]
            ):
                continue
            if candidate["start"] < last_accepted_end:
                continue
            accepted.append(candidate)
            last_accepted_end = candidate["end"]

        selected.extend(accepted)
        blocked = _merge_intervals(
            (*blocked, *((item["start"], item["end"]) for item in accepted))
        )

    selected.sort(key=lambda item: (item["start"], item["end"], item["kind"]))
    return selected


def scan_text(text: str) -> Sequence[DetectorFinding]:
    """Run primary and supplemental detectors against unchanged source text."""
    utf16_offsets = build_utf16_offsets(text)
    raw_gitleaks_findings: list[DetectorFinding] = [
        {
            "kind": f"gitleaks:{finding.rule_id}",
            "severity": "high",
            "start": finding.utf16_start,
            "end": finding.utf16_end,
        }
        for finding in GITLEAKS_CLIENT.scan(text)
    ]
    if len(raw_gitleaks_findings) > MAX_SCAN_FINDINGS:
        raise ScanCapacityError
    upstream_spans = {
        (finding["start"], finding["end"])
        for finding in raw_gitleaks_findings
        if finding["kind"] != f"gitleaks:{OWNED_GITLEAKS_ASSIGNMENT_RULE}"
    }
    # The owned rule has "generic" in its ID so Gitleaks does not suppress an
    # upstream generic finding for the same value. Prefer upstream provenance
    # when both rule layers return the exact same secret span.
    gitleaks_findings = [
        finding
        for finding in raw_gitleaks_findings
        if finding["kind"] != f"gitleaks:{OWNED_GITLEAKS_ASSIGNMENT_RULE}"
        or (finding["start"], finding["end"]) not in upstream_spans
    ]
    findings: list[DetectorFinding] = []
    for detector in DETECTORS:
        try:
            detector_findings = detector.detect(
                text,
                utf16_offsets=utf16_offsets,
                max_findings=(
                    MAX_SCAN_FINDINGS
                    - len(raw_gitleaks_findings)
                    - len(findings)
                ),
            )
        except DetectionLimitExceeded:
            raise ScanCapacityError from None
        findings.extend(detector_findings)

    custom_secrets = [finding for finding in findings if finding["severity"] == "high"]
    gitleaks_spans = {(finding["start"], finding["end"]) for finding in gitleaks_findings}
    # An exact-span supplemental duplicate adds no distinct redaction target.
    # Keep the primary Gitleaks provenance; preserve all differing spans.
    secrets = sorted(
        (*gitleaks_findings, *(
            finding
            for finding in custom_secrets
            if (finding["start"], finding["end"]) not in gitleaks_spans
        )),
        key=lambda finding: (
            finding["start"],
            finding["end"],
            0 if finding["kind"].startswith("gitleaks:") else 1,
            finding["kind"],
        ),
    )
    context_candidates = sorted(
        (finding for finding in findings if finding["severity"] == "informational"),
        key=lambda finding: (
            CONTEXT_OVERLAP_PRIORITY[finding["kind"]],
            finding["start"],
            finding["end"],
            finding["kind"],
        ),
    )
    context = _select_context(context_candidates, secrets)
    return tuple((*secrets, *context))
