from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import ipaddress
import re
from typing import Literal, Match, Pattern, Protocol, TypedDict

from paste_scrubber.offsets import build_utf16_offsets


FindingSeverity = Literal["high", "informational"]
FindingKind = Literal[
    "pem_private_key",
    "github_personal_access_token",
    "aws_access_key_id",
    "google_api_key",
    "azure_devops_pat",
    "jwt",
    "yaml_secret_value",
    "ipv4_rfc1918",
    "ipv4_loopback",
    "ipv4_link_local",
    "ipv4_shared",
    "ipv4_multicast",
    "ipv4_unspecified",
    "ipv4_documentation",
    "ipv4_global",
    "ipv4_special",
    "ipv6_unique_local",
    "ipv6_link_local",
    "ipv6_loopback",
    "ipv6_ipv4_mapped",
    "ipv6_multicast",
    "ipv6_unspecified",
    "ipv6_documentation",
    "ipv6_global",
    "ipv6_special",
    "email_address",
    "fqdn",
    "unc_path",
    "windows_path",
    "posix_path",
    "mac_address",
    "uuid",
]
DetectorCategory = Literal["secret", "context"]
DetectorConfidence = Literal["high", "medium"]


class DetectorFinding(TypedDict):
    """Content-free location returned by an internal detector."""

    kind: FindingKind
    severity: FindingSeverity
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class DetectorMetadata:
    """Internal registration data that is never serialized in findings."""

    name: FindingKind
    version: str
    category: DetectorCategory
    confidence: DetectorConfidence


class Detector(Protocol):
    """Inspect immutable source text and return browser-native source ranges."""

    metadata: DetectorMetadata

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]: ...


class DetectionLimitExceeded(Exception):
    """The request-wide detector finding budget would be exceeded."""


PRIVATE_KEY_HEADER = re.compile(
    r"^-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(?=\r?$)",
    re.MULTILINE,
)
GITHUB_PERSONAL_ACCESS_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_])(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})"
    r"(?![A-Za-z0-9_])"
)
AWS_ACCESS_KEY_ID = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?!(?:AKIA|ASIA)IOSFODNN7EXAMPLE)"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}"
    r"(?![A-Za-z0-9])"
)
GOOGLE_API_KEY = re.compile(
    r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
)
AZURE_DEVOPS_PAT = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}(?![A-Za-z0-9])"
)
JWT_SHAPE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<header>eyJ[A-Za-z0-9_-]{5,})\."
    r"(?P<payload>[A-Za-z0-9_-]{3,})\."
    r"(?P<signature>[A-Za-z0-9_-]{16,})"
    r"(?![A-Za-z0-9_-])"
)
YAML_SECRET_ASSIGNMENT = re.compile(
    r"^[ ]*"
    r"(?P<key>"
    r"password|passwd|api(?:_|-)?key|access(?:_|-)?token|"
    r"auth(?:_|-)?token|bearer(?:_|-)?token|client(?:_|-)?secret|"
    r"secret(?:_|-)?key"
    r")"
    r"[ \t]*:[ \t]*(?P<value>[^\r\n]*)(?=\r?$)",
    re.IGNORECASE | re.MULTILINE,
)

YAML_PLAIN_NON_SECRET_VALUES = frozenset(
    {"", "~", "null", "true", "false", "yes", "no", "on", "off"}
)
YAML_PLAIN_INDICATORS = frozenset("!&*|>{[?'\"%@`")

IPV4_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9_.])"
    r"(?P<address>(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3})"
    r"(?![A-Za-z0-9_]|\.[0-9])"
)
IPV6_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9:.%])"
    r"(?P<address>::|(?=[0-9A-Fa-f:.]*:)[0-9A-Fa-f:.]*[0-9A-Fa-f])"
    r"(?![A-Za-z0-9:.%])"
)
EMAIL_ADDRESS = re.compile(
    r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])"
    r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
    r"(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}"
    r"(?![A-Za-z0-9_-])"
)
FQDN = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){2,}"
    r"[A-Za-z]{2,63}"
    r"(?![A-Za-z0-9_-])"
)
UNC_PATH = re.compile(
    r"(?<![\\A-Za-z0-9])"
    r"\\\\[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
    r"\\[^\s<>:\"/\\|?*]+"
    r"(?:\\[^\s<>:\"/\\|?*]+)*"
)
WINDOWS_PATH = re.compile(
    r"(?<![A-Za-z0-9])"
    r"[A-Za-z]:\\[^\s<>:\"/\\|?*]+"
    r"(?:\\[^\s<>:\"/\\|?*]+)*"
)
POSIX_PATH = re.compile(
    r"(?<![A-Za-z0-9:/])"
    r"/(?:etc|var|home|opt|srv|usr|tmp|run|mnt|media|root|workspace|data|logs?)"
    r"(?:/[A-Za-z0-9._@%+,:=-]+)+"
)
MAC_ADDRESS = re.compile(
    r"(?<![A-Za-z0-9])"
    r"[0-9A-Fa-f]{2}(?P<separator>[:-])"
    r"[0-9A-Fa-f]{2}(?P=separator)"
    r"[0-9A-Fa-f]{2}(?P=separator)"
    r"[0-9A-Fa-f]{2}(?P=separator)"
    r"[0-9A-Fa-f]{2}(?P=separator)[0-9A-Fa-f]{2}"
    r"(?![A-Za-z0-9])"
)
CANONICAL_UUID = re.compile(
    r"(?<![A-Za-z0-9{])"
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
    r"(?![A-Za-z0-9}])"
)

IPV4_RFC1918_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
IPV4_SHARED_NETWORK = ipaddress.ip_network("100.64.0.0/10")
IPV4_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
IPV6_UNIQUE_LOCAL_NETWORK = ipaddress.ip_network("fc00::/7")
IPV6_DOCUMENTATION_NETWORK = ipaddress.ip_network("2001:db8::/32")


def _finding_from_match(
    utf16_offsets: tuple[int, ...],
    match: Match[str],
    kind: FindingKind,
) -> DetectorFinding:
    return {
        "kind": kind,
        "severity": "high",
        "start": utf16_offsets[match.start()],
        "end": utf16_offsets[match.end()],
    }


def _context_finding_from_span(
    utf16_offsets: tuple[int, ...],
    start: int,
    end: int,
    kind: FindingKind,
) -> DetectorFinding:
    return {
        "kind": kind,
        "severity": "informational",
        "start": utf16_offsets[start],
        "end": utf16_offsets[end],
    }


def _offsets_for(
    text: str,
    utf16_offsets: tuple[int, ...] | None,
) -> tuple[int, ...]:
    if utf16_offsets is None:
        return build_utf16_offsets(text)
    if len(utf16_offsets) != len(text) + 1:
        raise ValueError("UTF-16 offset map does not match the source text")
    return utf16_offsets


def _detect_pattern(
    text: str,
    pattern: Pattern[str],
    kind: FindingKind,
    utf16_offsets: tuple[int, ...] | None,
    max_findings: int | None,
) -> Sequence[DetectorFinding]:
    offsets = _offsets_for(text, utf16_offsets)
    findings: list[DetectorFinding] = []
    for match in pattern.finditer(text):
        if max_findings is not None and len(findings) >= max_findings:
            raise DetectionLimitExceeded
        findings.append(_finding_from_match(offsets, match, kind))
    return tuple(findings)


def _yaml_quoted_value_end(value: str, quote: str) -> int | None:
    index = 1
    while index < len(value):
        character = value[index]
        if quote == '"' and character == "\\":
            index += 2
            continue
        if character != quote:
            index += 1
            continue
        if quote == "'" and index + 1 < len(value) and value[index + 1] == "'":
            index += 2
            continue
        return index
    return None


def _yaml_tail_is_comment_or_whitespace(tail: str) -> bool:
    if not tail:
        return True
    if tail[0] not in " \t":
        return False
    remainder = tail.lstrip(" \t")
    return not remainder or remainder.startswith("#")


def _yaml_value_span(value: str) -> tuple[int, int] | None:
    if not value:
        return None

    if value[0] in {'"', "'"}:
        closing_quote = _yaml_quoted_value_end(value, value[0])
        if closing_quote is None or not value[1:closing_quote].strip():
            return None
        if not _yaml_tail_is_comment_or_whitespace(value[closing_quote + 1 :]):
            return None
        return 1, closing_quote

    comment_start = next(
        (
            index
            for index, character in enumerate(value)
            if character == "#" and (index == 0 or value[index - 1] in " \t")
        ),
        len(value),
    )
    scalar = value[:comment_start].rstrip(" \t")
    if scalar.casefold() in YAML_PLAIN_NON_SECRET_VALUES:
        return None
    if scalar[0] in YAML_PLAIN_INDICATORS:
        return None
    if scalar in {"-", ":", "...", "---"}:
        return None
    if ": " in scalar or ":\t" in scalar:
        return None
    return 0, len(scalar)


class PemPrivateKeyHeaderDetector:
    """Detect exact PEM/OpenSSH private-key header shapes."""

    metadata = DetectorMetadata("pem_private_key", "1", "secret", "high")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        return _detect_pattern(
            text, PRIVATE_KEY_HEADER, self.metadata.name, utf16_offsets, max_findings
        )


class GitHubPersonalAccessTokenDetector:
    """Detect fixed-format classic and fine-grained GitHub PATs."""

    metadata = DetectorMetadata(
        "github_personal_access_token",
        "1",
        "secret",
        "high",
    )

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        return _detect_pattern(
            text,
            GITHUB_PERSONAL_ACCESS_TOKEN,
            self.metadata.name,
            utf16_offsets,
            max_findings,
        )


class AwsAccessKeyIdDetector:
    """Detect fixed-format long-term and temporary AWS access-key IDs."""

    metadata = DetectorMetadata("aws_access_key_id", "1", "secret", "high")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        return _detect_pattern(
            text, AWS_ACCESS_KEY_ID, self.metadata.name, utf16_offsets, max_findings
        )


class GoogleApiKeyDetector:
    """Detect Google API key strings with the provider-specific AIza prefix."""

    metadata = DetectorMetadata("google_api_key", "1", "secret", "high")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        return _detect_pattern(
            text, GOOGLE_API_KEY, self.metadata.name, utf16_offsets, max_findings
        )


class AzureDevOpsPatDetector:
    """Detect 84-character Azure DevOps PATs with the fixed AZDO signature."""

    metadata = DetectorMetadata("azure_devops_pat", "1", "secret", "high")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        return _detect_pattern(
            text, AZURE_DEVOPS_PAT, self.metadata.name, utf16_offsets, max_findings
        )


class JwtDetector:
    """Detect signed JWT shapes without decoding or validating token contents."""

    metadata = DetectorMetadata("jwt", "1", "secret", "high")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        offsets = _offsets_for(text, utf16_offsets)
        findings: list[DetectorFinding] = []
        for match in JWT_SHAPE.finditer(text):
            segment_lengths = (
                match.end(name) - match.start(name)
                for name in ("header", "payload", "signature")
            )
            if any(length % 4 == 1 for length in segment_lengths):
                continue
            if max_findings is not None and len(findings) >= max_findings:
                raise DetectionLimitExceeded
            findings.append(_finding_from_match(offsets, match, self.metadata.name))
        return tuple(findings)


class YamlSecretValueDetector:
    """Detect values of an exact bounded set of YAML-shaped secret keys."""

    metadata = DetectorMetadata("yaml_secret_value", "1", "secret", "medium")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        offsets = _offsets_for(text, utf16_offsets)
        findings: list[DetectorFinding] = []
        for assignment in YAML_SECRET_ASSIGNMENT.finditer(text):
            value_span = _yaml_value_span(assignment.group("value"))
            if value_span is None:
                continue
            value_start, value_end = value_span
            start = assignment.start("value") + value_start
            end = assignment.start("value") + value_end
            if max_findings is not None and len(findings) >= max_findings:
                raise DetectionLimitExceeded
            findings.append(
                {
                    "kind": self.metadata.name,
                    "severity": "high",
                    "start": offsets[start],
                    "end": offsets[end],
                }
            )
        return tuple(findings)


def _classify_ipv4(address: ipaddress.IPv4Address) -> FindingKind:
    if address == ipaddress.IPv4Address("0.0.0.0"):
        return "ipv4_unspecified"
    if any(address in network for network in IPV4_RFC1918_NETWORKS):
        return "ipv4_rfc1918"
    if address.is_loopback:
        return "ipv4_loopback"
    if address.is_link_local:
        return "ipv4_link_local"
    if address in IPV4_SHARED_NETWORK:
        return "ipv4_shared"
    if address.is_multicast:
        return "ipv4_multicast"
    if any(address in network for network in IPV4_DOCUMENTATION_NETWORKS):
        return "ipv4_documentation"
    if address.is_global:
        return "ipv4_global"
    return "ipv4_special"


def _classify_ipv6(address: ipaddress.IPv6Address) -> FindingKind:
    if address.ipv4_mapped is not None:
        return "ipv6_ipv4_mapped"
    if address == ipaddress.IPv6Address("::"):
        return "ipv6_unspecified"
    if address == ipaddress.IPv6Address("::1"):
        return "ipv6_loopback"
    if address in IPV6_UNIQUE_LOCAL_NETWORK:
        return "ipv6_unique_local"
    if address.is_link_local:
        return "ipv6_link_local"
    if address.is_multicast:
        return "ipv6_multicast"
    if address in IPV6_DOCUMENTATION_NETWORK:
        return "ipv6_documentation"
    if address.is_global:
        return "ipv6_global"
    return "ipv6_special"


class Ipv4ContextDetector:
    """Detect one technically precise class of dotted-quad IPv4 address."""

    def __init__(self, kind: FindingKind) -> None:
        self.metadata = DetectorMetadata(kind, "1", "context", "high")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        offsets = _offsets_for(text, utf16_offsets)
        findings: list[DetectorFinding] = []
        for match in IPV4_CANDIDATE.finditer(text):
            candidate = match.group("address")
            try:
                address = ipaddress.IPv4Address(candidate)
            except ipaddress.AddressValueError:
                continue
            if _classify_ipv4(address) != self.metadata.name:
                continue
            if max_findings is not None and len(findings) >= max_findings:
                raise DetectionLimitExceeded
            findings.append(
                _context_finding_from_span(
                    offsets,
                    match.start("address"),
                    match.end("address"),
                    self.metadata.name,
                )
            )
        return tuple(findings)


class Ipv6ContextDetector:
    """Detect one technically precise class of validated IPv6 address."""

    def __init__(self, kind: FindingKind) -> None:
        self.metadata = DetectorMetadata(kind, "1", "context", "high")

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        offsets = _offsets_for(text, utf16_offsets)
        findings: list[DetectorFinding] = []
        for match in IPV6_CANDIDATE.finditer(text):
            candidate = match.group("address")
            if candidate.count(":") < 2:
                continue
            try:
                address = ipaddress.IPv6Address(candidate)
            except ipaddress.AddressValueError:
                continue
            if _classify_ipv6(address) != self.metadata.name:
                continue
            if max_findings is not None and len(findings) >= max_findings:
                raise DetectionLimitExceeded
            findings.append(
                _context_finding_from_span(
                    offsets,
                    match.start("address"),
                    match.end("address"),
                    self.metadata.name,
                )
            )
        return tuple(findings)


class PatternContextDetector:
    """Detect one conservative context shape without interpreting its value."""

    def __init__(
        self,
        kind: FindingKind,
        pattern: Pattern[str],
        confidence: DetectorConfidence,
    ) -> None:
        self.metadata = DetectorMetadata(kind, "1", "context", confidence)
        self._pattern = pattern

    def detect(
        self,
        text: str,
        *,
        utf16_offsets: tuple[int, ...] | None = None,
        max_findings: int | None = None,
    ) -> Sequence[DetectorFinding]:
        offsets = _offsets_for(text, utf16_offsets)
        findings: list[DetectorFinding] = []
        for match in self._pattern.finditer(text):
            if max_findings is not None and len(findings) >= max_findings:
                raise DetectionLimitExceeded
            findings.append(
                _context_finding_from_span(
                    offsets,
                    match.start(),
                    match.end(),
                    self.metadata.name,
                )
            )
        return tuple(findings)
