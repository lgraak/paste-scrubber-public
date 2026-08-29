from __future__ import annotations

from collections.abc import Sequence

import pytest

import paste_scrubber.scanner as scanner_module
from paste_scrubber.detectors import (
    AwsAccessKeyIdDetector,
    AzureDevOpsPatDetector,
    CANONICAL_UUID,
    Detector,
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
    POSIX_PATH,
    PatternContextDetector,
    UNC_PATH,
    WINDOWS_PATH,
    YamlSecretValueDetector,
)
from paste_scrubber.scanner import (
    DETECTORS,
    ScanCapacityError,
    REGISTERED_FINDING_KINDS,
    _registered_finding_kinds,
    scan_text,
)


PRIVATE_KEY_HEADER = "-----BEGIN " + "PRIVATE KEY-----"
GITHUB_CLASSIC_PAT = "ghp_" + "Ab3" * 12
GITHUB_FINE_GRAINED_PAT = "github_pat_" + "Ab3_" * 20 + "Z9"
AWS_LONG_TERM_ACCESS_KEY_ID = "AKIA" + "A2B3C4D5E6F7G8H9"
AWS_TEMPORARY_ACCESS_KEY_ID = "ASIA" + "Q2W3E4R5T6Y7U8I9"
GOOGLE_KEY = "AIza" + "Ab0_" * 8 + "Xy9"
AZURE_DEVOPS_TOKEN = "Ab0" * 25 + "X" + "AZDO" + "Y9z4"
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiJ9."
    "eyJzdWIiOiJzeW50aGV0aWMifQ."
    + "Ab0_" * 10
    + "Xy9"
)


@pytest.mark.parametrize(
    "header",
    [
        PRIVATE_KEY_HEADER,
        "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----",
        "-----BEGIN RSA " + "PRIVATE KEY-----",
        "-----BEGIN EC " + "PRIVATE KEY-----",
        "-----BEGIN DSA " + "PRIVATE KEY-----",
        "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
    ],
)
def test_private_key_headers_are_high_severity_findings(header: str) -> None:
    assert PemPrivateKeyHeaderDetector().detect(header) == (
        {
            "kind": "pem_private_key",
            "severity": "high",
            "start": 0,
            "end": len(header),
        },
    )


@pytest.mark.parametrize(
    ("detector", "kind", "token"),
    [
        (
            GitHubPersonalAccessTokenDetector(),
            "github_personal_access_token",
            GITHUB_CLASSIC_PAT,
        ),
        (
            GitHubPersonalAccessTokenDetector(),
            "github_personal_access_token",
            GITHUB_FINE_GRAINED_PAT,
        ),
        (
            AwsAccessKeyIdDetector(),
            "aws_access_key_id",
            AWS_LONG_TERM_ACCESS_KEY_ID,
        ),
        (
            AwsAccessKeyIdDetector(),
            "aws_access_key_id",
            AWS_TEMPORARY_ACCESS_KEY_ID,
        ),
        (GoogleApiKeyDetector(), "google_api_key", GOOGLE_KEY),
        (AzureDevOpsPatDetector(), "azure_devops_pat", AZURE_DEVOPS_TOKEN),
        (JwtDetector(), "jwt", JWT_TOKEN),
    ],
)
def test_token_detectors_return_only_exact_utf16_spans(
    detector: Detector,
    kind: FindingKind,
    token: str,
) -> None:
    prefix = "café 😀 e\u0301lan 雪\n"
    source = f"{prefix}{token}\r\ntrailing text"
    expected_start = len(prefix.encode("utf-16-le")) // 2

    findings = detector.detect(source)

    assert findings == (
        {
            "kind": kind,
            "severity": "high",
            "start": expected_start,
            "end": expected_start + len(token),
        },
    )
    assert set(findings[0]) == {"kind", "severity", "start", "end"}
    assert token not in repr(findings)


@pytest.mark.parametrize(
    ("detector", "text"),
    [
        (PemPrivateKeyHeaderDetector(), "-----BEGIN PUBLIC KEY-----"),
        (PemPrivateKeyHeaderDetector(), "-----BEGIN CERTIFICATE-----"),
        (PemPrivateKeyHeaderDetector(), PRIVATE_KEY_HEADER[:-1]),
        (PemPrivateKeyHeaderDetector(), "-----begin " + "private key-----"),
        (PemPrivateKeyHeaderDetector(), f"prefix {PRIVATE_KEY_HEADER}"),
        (PemPrivateKeyHeaderDetector(), f"{PRIVATE_KEY_HEADER} suffix"),
        (PemPrivateKeyHeaderDetector(), f"  {PRIVATE_KEY_HEADER}"),
        (PemPrivateKeyHeaderDetector(), "password = example-secret"),
        (GitHubPersonalAccessTokenDetector(), "ghp_" + "A" * 35),
        (GitHubPersonalAccessTokenDetector(), "ghp_" + "A" * 37),
        (GitHubPersonalAccessTokenDetector(), "x" + GITHUB_CLASSIC_PAT),
        (GitHubPersonalAccessTokenDetector(), GITHUB_FINE_GRAINED_PAT + "_"),
        (AwsAccessKeyIdDetector(), "AKIA" + "A" * 15),
        (AwsAccessKeyIdDetector(), "AKIAIOSFODNN7EXAMPLE"),
        (AwsAccessKeyIdDetector(), "x" + AWS_LONG_TERM_ACCESS_KEY_ID),
        (GoogleApiKeyDetector(), "AIza" + "A" * 34),
        (GoogleApiKeyDetector(), GOOGLE_KEY + "_"),
        (AzureDevOpsPatDetector(), "A" * 75 + "AZDO" + "B" * 5),
        (AzureDevOpsPatDetector(), "x" + AZURE_DEVOPS_TOKEN),
        (JwtDetector(), "alpha.beta.gamma"),
        (JwtDetector(), "eyJhbGciOiJIUzI1NiJ9.payload"),
        (JwtDetector(), "eyJhbGciOiJIUzI1NiJ9.e30.short"),
        (JwtDetector(), "eyJAAAAAA.e30." + "A" * 16),
        (JwtDetector(), "x" + JWT_TOKEN),
    ],
)
def test_near_miss_and_boundary_text_is_not_detected(
    detector: Detector,
    text: str,
) -> None:
    assert detector.detect(text) == ()


def test_private_key_multiple_findings_are_returned_in_source_order() -> None:
    first = PRIVATE_KEY_HEADER
    second = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
    text = f"{first}\nordinary text\n{second}"

    assert PemPrivateKeyHeaderDetector().detect(text) == (
        {
            "kind": "pem_private_key",
            "severity": "high",
            "start": 0,
            "end": len(first),
        },
        {
            "kind": "pem_private_key",
            "severity": "high",
            "start": len(first) + len("\nordinary text\n"),
            "end": len(text),
        },
    )


@pytest.mark.parametrize(
    ("key", "rendered_value", "expected_value"),
    [
        ("password", '"synthetic-example"', "synthetic-example"),
        ("PASSWD", "'synthetic-value'", "synthetic-value"),
        ("api_key", "synthetic-api-value", "synthetic-api-value"),
        ("apikey", "synthetic-api-value", "synthetic-api-value"),
        ("api-key", "synthetic-api-value", "synthetic-api-value"),
        ("access_token", "synthetic-access-value", "synthetic-access-value"),
        ("authToken", "synthetic-auth-value", "synthetic-auth-value"),
        ("bearer-token", "synthetic-bearer-value", "synthetic-bearer-value"),
        ("client_secret", "synthetic-client-value", "synthetic-client-value"),
        (
            "secretKey",
            '"synthetic-😀-雪-e\u0301"',
            "synthetic-😀-雪-e\u0301",
        ),
    ],
)
def test_yaml_secret_keys_return_only_the_direct_scalar_value_span(
    key: str,
    rendered_value: str,
    expected_value: str,
) -> None:
    prefix = "services:\r\n  café: 😀 e\u0301lan 雪\r\n    "
    source = f"{prefix}{key}: {rendered_value}  # retained comment\r\n"
    expected_start = (
        len(source[: source.index(expected_value)].encode("utf-16-le")) // 2
    )
    expected_end = expected_start + len(expected_value.encode("utf-16-le")) // 2

    findings = YamlSecretValueDetector().detect(source)

    assert findings == (
        {
            "kind": "yaml_secret_value",
            "severity": "high",
            "start": expected_start,
            "end": expected_end,
        },
    )
    assert expected_value not in repr(findings)


def test_yaml_quotes_escapes_comments_and_multiple_line_endings_are_lexical() -> None:
    source = (
        'password: "synthetic-\\"quoted" # first\r\n'
        "  client_secret: 'synthetic-''quoted'\n"
        "auth_token: synthetic plain value   # second\r\n"
    )
    expected_values = (
        'synthetic-\\"quoted',
        "synthetic-''quoted",
        "synthetic plain value",
    )

    findings = YamlSecretValueDetector().detect(source)

    assert len(findings) == len(expected_values)
    for finding, expected_value in zip(findings, expected_values, strict=True):
        expected_start = len(
            source[: source.index(expected_value)].encode("utf-16-le")
        ) // 2
        assert finding["start"] == expected_start
        assert finding["end"] == expected_start + len(
            expected_value.encode("utf-16-le")
        ) // 2


@pytest.mark.parametrize(
    "source",
    [
        "password_policy: enabled",
        "password_min_length: 14",
        "token_expiration: 3600",
        "secret_algorithm: AES256",
        "api_key_required: true",
        "token: synthetic-value",
        "secret: synthetic-value",
        "password = synthetic-value",
        "- password: synthetic-value",
        "'password': synthetic-value",
        'password: "unterminated',
        "password: 'unterminated",
        'password: "synthetic" trailing',
        "password: |\n  synthetic-value",
        "password: >\n  synthetic-value",
        "password: &value synthetic-value",
        "password: *value",
        "password: {nested: value}",
        "password: [one, two]",
        "password: null",
        "password: TRUE",
        "password: ~",
        "password: # comment only",
        'password: ""',
        "password: ''",
        'password: "   "',
        "\tpassword: synthetic-value",
    ],
)
def test_yaml_ambiguous_and_out_of_scope_forms_are_not_detected(source: str) -> None:
    assert YamlSecretValueDetector().detect(source) == ()


def test_yaml_formatting_fixture_is_unchanged_and_only_password_is_detected() -> None:
    source = (
        "services:\n"
        "  app:\n"
        "    environment:\n"
        '      PASSWORD: "synthetic-example"\n'
        "      TOKEN: 'synthetic-token'\n"
        "      BLOCK: |\n"
        "        line one\n"
        "          line two\n"
    )
    canonical = source
    value = "synthetic-example"
    start = len(source[: source.index(value)].encode("utf-16-le")) // 2

    assert YamlSecretValueDetector().detect(source) == (
        {
            "kind": "yaml_secret_value",
            "severity": "high",
            "start": start,
            "end": start + len(value),
        },
    )
    assert source == canonical


def test_crlf_line_ending_is_not_included_in_private_key_range() -> None:
    prefix = "ordinary text\r\n"

    assert PemPrivateKeyHeaderDetector().detect(
        f"{prefix}{PRIVATE_KEY_HEADER}\r\ntrailing text"
    ) == (
        {
            "kind": "pem_private_key",
            "severity": "high",
            "start": len(prefix),
            "end": len(prefix) + len(PRIVATE_KEY_HEADER),
        },
    )


@pytest.mark.parametrize(
    ("kind", "address"),
    [
        ("ipv4_rfc1918", "192.168.77.15"),
        ("ipv4_loopback", "127.0.0.1"),
        ("ipv4_link_local", "169.254.10.20"),
        ("ipv4_shared", "100.64.10.20"),
        ("ipv4_multicast", "239.1.2.3"),
        ("ipv4_unspecified", "0.0.0.0"),
        ("ipv4_documentation", "198.51.100.23"),
        ("ipv4_global", "8.8.8.8"),
        ("ipv4_special", "255.255.255.255"),
    ],
)
def test_ipv4_classes_are_technically_distinct_and_exact(
    kind: FindingKind,
    address: str,
) -> None:
    prefix = "café 😀 e\u0301lan 雪\n"
    finding = Ipv4ContextDetector(kind).detect(f"{prefix}{address} trailing")
    start = len(prefix.encode("utf-16-le")) // 2

    assert finding == (
        {
            "kind": kind,
            "severity": "informational",
            "start": start,
            "end": start + len(address),
        },
    )
    assert address not in repr(finding)


@pytest.mark.parametrize(
    "source",
    [
        "999.1.2.3",
        "192.168.001.2",
        "version1.2.3.4beta",
        "1.2.3",
        "1.2.3.4.5",
    ],
)
def test_invalid_or_embedded_ipv4_candidates_are_rejected(source: str) -> None:
    assert not any(
        detector.detect(source)
        for detector in DETECTORS
        if detector.metadata.name.startswith("ipv4_")
    )


@pytest.mark.parametrize(
    ("kind", "address"),
    [
        ("ipv6_unique_local", "fd12:3456::1"),
        ("ipv6_link_local", "fe80::1234"),
        ("ipv6_loopback", "::1"),
        ("ipv6_ipv4_mapped", "::ffff:192.0.2.8"),
        ("ipv6_multicast", "ff02::1"),
        ("ipv6_unspecified", "::"),
        ("ipv6_documentation", "2001:db8::5"),
        ("ipv6_global", "2606:4700:4700::1111"),
        ("ipv6_special", "2001::1"),
    ],
)
def test_ipv6_classes_are_validated_and_exact(
    kind: FindingKind,
    address: str,
) -> None:
    prefix = "é😀e\u0301雪 "
    finding = Ipv6ContextDetector(kind).detect(f"{prefix}[{address}]")
    start = len(f"{prefix}[".encode("utf-16-le")) // 2

    assert finding == (
        {
            "kind": kind,
            "severity": "informational",
            "start": start,
            "end": start + len(address),
        },
    )


@pytest.mark.parametrize(
    "source",
    [
        "2001:::1",
        "fe80::1%12",
        "x2001:db8::1",
        "2001:db8::1x",
        "12:30",
        "face: feed",
        "not-an-ipv6",
    ],
)
def test_invalid_or_scoped_ipv6_candidates_are_rejected(source: str) -> None:
    assert not any(
        detector.detect(source)
        for detector in DETECTORS
        if detector.metadata.name.startswith("ipv6_")
    )


@pytest.mark.parametrize(
    ("kind", "pattern", "value", "confidence"),
    [
        ("email_address", EMAIL_ADDRESS, "admin@example.test", "high"),
        ("fqdn", FQDN, "server01.example.test", "medium"),
        ("unc_path", UNC_PATH, r"\\server01\deploy\folder", "medium"),
        ("windows_path", WINDOWS_PATH, r"C:\ProgramData\App\config.yaml", "high"),
        ("posix_path", POSIX_PATH, "/etc/nginx/nginx.conf", "medium"),
        ("mac_address", MAC_ADDRESS, "00:11:22:33:44:55", "high"),
        ("mac_address", MAC_ADDRESS, "00-11-22-33-44-55", "high"),
        ("uuid", CANONICAL_UUID, "550e8400-e29b-41d4-a716-446655440000", "high"),
    ],
)
def test_structured_context_shapes_return_content_free_ranges(
    kind: FindingKind,
    pattern,
    value: str,
    confidence: str,
) -> None:
    prefix = "accent é emoji 😀 combining e\u0301 non-Latin 雪\n"
    detector = PatternContextDetector(kind, pattern, confidence)
    findings = detector.detect(f"{prefix}{value} trailing")
    start = len(prefix.encode("utf-16-le")) // 2

    assert findings == (
        {
            "kind": kind,
            "severity": "informational",
            "start": start,
            "end": start + len(value.encode("utf-16-le")) // 2,
        },
    )
    assert value not in repr(findings)


@pytest.mark.parametrize(
    ("kind", "pattern", "source"),
    [
        ("email_address", EMAIL_ADDRESS, ".admin@example.test"),
        ("email_address", EMAIL_ADDRESS, "admin@example"),
        ("fqdn", FQDN, "example.test"),
        ("fqdn", FQDN, "v1.2.3"),
        ("fqdn", FQDN, "app.log"),
        ("unc_path", UNC_PATH, r"\server\share"),
        ("windows_path", WINDOWS_PATH, r"C:relative\path"),
        ("posix_path", POSIX_PATH, "https://example.test/etc/nginx"),
        ("posix_path", POSIX_PATH, "/custom/path"),
        ("mac_address", MAC_ADDRESS, "00:11:22:33:44"),
        ("mac_address", MAC_ADDRESS, "00:11-22:33:44:55"),
        ("mac_address", MAC_ADDRESS, "x00:11:22:33:44:55"),
        ("uuid", CANONICAL_UUID, "{550e8400-e29b-41d4-a716-446655440000}"),
        ("uuid", CANONICAL_UUID, "x550e8400-e29b-41d4-a716-446655440000"),
    ],
)
def test_noisy_or_ambiguous_context_shapes_are_rejected(
    kind: FindingKind,
    pattern,
    source: str,
) -> None:
    assert PatternContextDetector(kind, pattern, "medium").detect(source) == ()


def test_context_overlap_suppression_is_deterministic_and_display_only() -> None:
    source = (
        "admin@team.example.test "
        r"\\server01.example.test\deploy "
        "::ffff:192.0.2.8 "
        "00:11:22:33:44:55 "
        '\npassword: "/etc/nginx/config"'
    )

    findings = scan_text(source)

    assert [finding["kind"] for finding in findings] == [
        "yaml_secret_value",
        "email_address",
        "unc_path",
        "ipv6_ipv4_mapped",
        "mac_address",
    ]
    assert all(finding["kind"] != "fqdn" for finding in findings)
    assert all(finding["kind"] != "ipv4_documentation" for finding in findings)
    assert all(finding["kind"] != "posix_path" for finding in findings)


def test_secrets_precede_many_context_findings_and_each_tier_is_source_ordered() -> None:
    context = " ".join(f"192.168.77.{index}" for index in range(1, 41))
    source = f"{context}\n{PRIVATE_KEY_HEADER}\n127.0.0.1"

    findings = scan_text(source)

    assert findings[0]["kind"] == "pem_private_key"
    assert [finding["start"] for finding in findings[1:]] == sorted(
        finding["start"] for finding in findings[1:]
    )
    assert len(findings) == 42


def test_metadata_is_internal_versioned_and_unique() -> None:
    secret_names = (
        "pem_private_key",
        "github_personal_access_token",
        "aws_access_key_id",
        "google_api_key",
        "azure_devops_pat",
        "jwt",
        "yaml_secret_value",
    )
    context_names = (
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
    )
    assert tuple(detector.metadata.name for detector in DETECTORS) == (
        *secret_names,
        *context_names,
    )
    assert all(detector.metadata.version == "1" for detector in DETECTORS)
    assert all(
        detector.metadata.category == "secret"
        for detector in DETECTORS[: len(secret_names)]
    )
    assert all(
        detector.metadata.category == "context"
        for detector in DETECTORS[len(secret_names) :]
    )
    assert DETECTORS[6].metadata.confidence == "medium"
    assert {
        detector.metadata.name
        for detector in DETECTORS
        if detector.metadata.confidence == "medium"
    } == {"yaml_secret_value", "fqdn", "unc_path", "posix_path"}
    assert REGISTERED_FINDING_KINDS == {
        detector.metadata.name for detector in DETECTORS
    }


def test_duplicate_detector_names_are_rejected_at_registration() -> None:
    duplicate_detectors: Sequence[Detector] = (
        PemPrivateKeyHeaderDetector(),
        PemPrivateKeyHeaderDetector(),
    )

    with pytest.raises(ValueError, match="detector names must be unique"):
        _registered_finding_kinds(duplicate_detectors)


def test_scanner_invokes_every_registered_detector_without_returning_content() -> None:
    tokens = (
        PRIVATE_KEY_HEADER,
        GITHUB_CLASSIC_PAT,
        AWS_LONG_TERM_ACCESS_KEY_ID,
        GOOGLE_KEY,
        AZURE_DEVOPS_TOKEN,
        JWT_TOKEN,
        'password: "synthetic-yaml-value"',
        "192.168.77.15",
        "127.0.0.1",
        "169.254.10.20",
        "100.64.10.20",
        "239.1.2.3",
        "0.0.0.0",
        "198.51.100.23",
        "8.8.8.8",
        "255.255.255.255",
        "fd12:3456::1",
        "fe80::1234",
        "::1",
        "::ffff:192.0.2.8",
        "ff02::1",
        "::",
        "2001:db8::5",
        "2606:4700:4700::1111",
        "2001::1",
        "admin@example.test",
        "server01.example.test",
        r"\\server01\deploy\folder",
        r"C:\ProgramData\App\config.yaml",
        "/etc/nginx/nginx.conf",
        "00:11:22:33:44:55",
        "550e8400-e29b-41d4-a716-446655440000",
    )
    findings = scan_text("\n".join(tokens))

    assert {finding["kind"] for finding in findings} == (
        (REGISTERED_FINDING_KINDS - {"jwt", "yaml_secret_value"})
        | {
            "gitleaks:jwt",
            "gitleaks:paste-scrubber-generic-secret-assignment",
        }
    )
    assert all(
        set(finding) == {"kind", "severity", "start", "end"}
        for finding in findings
    )
    assert all(token not in repr(findings) for token in tokens)


def test_scan_builds_one_shared_utf16_offset_map(monkeypatch) -> None:
    calls = 0
    real_builder = scanner_module.build_utf16_offsets

    def recording_builder(text: str) -> tuple[int, ...]:
        nonlocal calls
        calls += 1
        return real_builder(text)

    monkeypatch.setattr(scanner_module, "build_utf16_offsets", recording_builder)
    monkeypatch.setattr(scanner_module.GITLEAKS_CLIENT, "scan", lambda text: ())

    findings = scan_text("😀 192.168.77.15 admin@example.test")

    assert calls == 1
    assert findings


def test_dense_context_input_fails_closed_at_shared_budget(monkeypatch) -> None:
    monkeypatch.setattr(scanner_module.GITLEAKS_CLIENT, "scan", lambda text: ())
    monkeypatch.setattr(scanner_module, "MAX_SCAN_FINDINGS", 3)

    with pytest.raises(ScanCapacityError):
        scan_text("192.168.77.1 192.168.77.2 192.168.77.3 192.168.77.4")
