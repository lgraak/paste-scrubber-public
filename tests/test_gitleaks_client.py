from __future__ import annotations

import json
from pathlib import Path
import os
import secrets
import sys
import threading
import time

import pytest

from paste_scrubber.gitleaks_client import (
    GitleaksClient,
    GitleaksScannerError,
    MAX_STDOUT_BYTES,
    validate_response,
)


FAKE_HELPER = r'''
import json
import sys
import time

mode = sys.argv[1]
if mode == "never-consume":
    time.sleep(60)
if mode in {"consume-hang", "partial-hang", "valid", "invalid-span", "zero", "malformed", "abnormal", "overflow", "stderr"}:
    source = sys.stdin.buffer.read()
if mode == "consume-hang":
    time.sleep(60)
if mode == "partial-hang":
    sys.stdout.write('{"schema_version":2')
    sys.stdout.flush()
    time.sleep(60)
if mode == "overflow":
    sys.stdout.buffer.write(b"x" * (int(sys.argv[2]) + 1))
    sys.stdout.flush()
elif mode == "malformed":
    sys.stdout.write("not-json")
elif mode == "abnormal":
    raise SystemExit(7)
elif mode == "stderr":
    sys.stderr.write("content-free diagnostic")
    raise SystemExit(0)
elif mode in {"valid", "invalid-span", "zero"}:
    end = 1
    if mode == "invalid-span":
        end = len(source) + 1
    if mode == "zero":
        end = 0
    response = {
        "schema_version": 2,
        "gitleaks_version": "v8.30.1",
        "finding_count": 1,
        "rule_counts": [{"rule_id": "synthetic-rule", "count": 1}],
        "findings": [{
            "rule_id": "synthetic-rule",
            "byte_start": 0,
            "byte_end": end,
            "utf16_start": 0,
            "utf16_end": end,
        }],
    }
    sys.stdout.write(json.dumps(response))
'''


def fake_client(tmp_path: Path, mode: str, *, timeout: float = 0.2) -> GitleaksClient:
    script = tmp_path / "fake_helper.py"
    script.write_text(FAKE_HELPER, encoding="utf-8")
    command = (sys.executable, str(script), mode)
    if mode == "overflow":
        command += (str(MAX_STDOUT_BYTES),)
    return GitleaksClient(
        helper_path=Path(sys.executable),
        helper_command=command,
        timeout_seconds=timeout,
    )


def assert_failure(client: GitleaksClient, source: str, code: str) -> None:
    with pytest.raises(GitleaksScannerError) as caught:
        client.scan(source)
    assert caught.value.code == code


def test_relative_helper_path_fails_closed(tmp_path: Path, monkeypatch) -> None:
    helper = tmp_path / "helper-placeholder"
    helper.write_text("not executable", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    assert_failure(
        GitleaksClient(helper_path=Path(helper.name)),
        "synthetic",
        "helper_unavailable",
    )


def test_valid_protocol_is_accepted(tmp_path: Path) -> None:
    finding = fake_client(tmp_path, "valid").scan("a")
    assert len(finding) == 1
    assert finding[0].rule_id == "synthetic-rule"


@pytest.mark.parametrize("mode", ["never-consume", "consume-hang", "partial-hang"])
def test_all_hang_shapes_are_terminated_and_reaped(tmp_path: Path, mode: str) -> None:
    started = time.monotonic()
    assert_failure(fake_client(tmp_path, mode), "a" * 262_144, "helper_timeout")
    assert time.monotonic() - started < 2


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        ("overflow", "output_overflow"),
        ("malformed", "malformed_protocol"),
        ("abnormal", "helper_abnormal_exit"),
        ("stderr", "helper_abnormal_exit"),
        ("invalid-span", "invalid_span"),
        ("zero", "invalid_span"),
    ],
)
def test_failure_classes_are_stable_and_content_free(
    tmp_path: Path, mode: str, code: str
) -> None:
    assert_failure(fake_client(tmp_path, mode), "marker-not-returned", code)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schema_version":2,"schema_version":2}',
        b'{"schema_version":2,"gitleaks_version":"v8.30.1","unexpected":"value"}',
    ],
)
def test_duplicate_or_unknown_protocol_fields_fail_closed(raw: bytes) -> None:
    with pytest.raises(GitleaksScannerError) as caught:
        validate_response("", b"", raw)
    assert caught.value.code == "malformed_protocol"


def test_concurrency_wait_is_bounded(tmp_path: Path) -> None:
    client = fake_client(tmp_path, "consume-hang", timeout=0.5)
    first_result: list[str] = []

    def run_first() -> None:
        try:
            client.scan("first")
        except GitleaksScannerError as error:
            first_result.append(error.code)

    thread = threading.Thread(target=run_first)
    thread.start()
    time.sleep(0.1)
    assert_failure(client, "second", "concurrency_unavailable")
    thread.join(timeout=2)
    assert first_result == ["helper_timeout"]


def test_real_helper_preserves_exact_unicode_coordinates() -> None:
    configured = Path(os.environ.get("PASTE_SCRUBBER_GITLEAKS_HELPER", ""))
    if not configured.is_file():
        pytest.skip("real helper binary was not provided")
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1m2N3p4Q5r6S7t8"
    source = f"é😀e\u0301\r\nprefix {token} suffix 雪"
    findings = GitleaksClient(helper_path=configured).scan(source)
    github = next(finding for finding in findings if finding.rule_id == "github-pat")
    selected = source.encode("utf-8")[github.byte_start:github.byte_end].decode("utf-8")
    assert selected == token
    assert source.encode("utf-16-le")[github.utf16_start * 2:github.utf16_end * 2].decode("utf-16-le") == selected


def test_real_helper_returns_every_maximum_buffer_finding() -> None:
    configured = Path(os.environ.get("PASTE_SCRUBBER_GITLEAKS_HELPER", ""))
    if not configured.is_file():
        pytest.skip("real helper binary was not provided")
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1m2N3p4Q5r6S7t8"
    line = (token + "\n").encode()
    source_bytes = line * (262_144 // len(line))
    source_bytes += b"x" * (262_144 - len(source_bytes))
    findings = GitleaksClient(helper_path=configured).scan(source_bytes.decode())
    assert len(findings) == 262_144 // len(line)
    assert findings[0].byte_start == 0
    assert findings[-1].byte_end <= 262_144


def test_vault_style_runtime_generated_values_merge_primary_and_supplemental_findings() -> None:
    from paste_scrubber.scanner import scan_text

    arbitrary_values = [secrets.token_urlsafe(24) for _ in range(5)]
    source = "\n".join(
        (
            f'vault_example_service_api_token_secret: "{arbitrary_values[0]}"',
            f'vault_example_secret_key: "{arbitrary_values[1]}"',
            f'vault_example_postgresql_password: "{arbitrary_values[2]}"',
            f'vault_example_backup_application_key: "{arbitrary_values[3]}"',
            f'vault_example_client_secret: "{arbitrary_values[4]}"',
            "-----BEGIN " + "PRIVATE KEY-----",
            secrets.token_urlsafe(48),
            "-----END " + "PRIVATE KEY-----",
        )
    )
    findings = scan_text(source)
    kinds = {finding["kind"] for finding in findings}
    assert {"pem_private_key", "gitleaks:private-key"} <= kinds
    assert kinds <= {
        "gitleaks:generic-api-key",
        "gitleaks:paste-scrubber-generic-secret-assignment",
        "pem_private_key",
        "gitleaks:private-key",
    }
    encoded_source = source.encode("utf-16-le")
    detected_values = {
        encoded_source[finding["start"] * 2 : finding["end"] * 2]
        for finding in findings
        if finding["kind"] in {
            "gitleaks:generic-api-key",
            "gitleaks:paste-scrubber-generic-secret-assignment",
        }
    }
    assert all(
        value.encode("utf-16-le") in detected_values for value in arbitrary_values
    )


def test_low_entropy_strong_secret_assignments_are_detected_with_exact_spans() -> None:
    from paste_scrubber.scanner import scan_text

    suffix = secrets.randbelow(10_000)
    values = (f"ordinary-secret-value-{suffix}", f"correct-horse-value-{suffix}")
    source = (
        f'vault_example_service_api_token_secret: "{values[0]}"\n'
        f"vault_example_postgresql_password = '{values[1]}'"
    )
    findings = scan_text(source)
    assert {finding["kind"] for finding in findings} == {
        "gitleaks:paste-scrubber-generic-secret-assignment"
    }
    assert {
        source.encode("utf-16-le")[
            finding["start"] * 2 : finding["end"] * 2
        ].decode("utf-16-le")
        for finding in findings
    } == set(values)


def test_dated_low_entropy_assignments_preserve_owned_provenance_and_exact_spans() -> None:
    from paste_scrubber.scanner import scan_text

    digit = secrets.randbelow(10)
    cases = (
        ("password_20260814", f"low-a-{digit}", "="),
        ("postgresql_password_20260814", f"low-b-{digit}", " = "),
        ("secret_key_20260814", f"low-c-{digit}", ": "),
        ("application_key_20260814", f"low-d-{digit}", ": "),
        ('"client_secret_20260814"', f"low-e-{digit}", ": "),
        ("api_token_secret_20260814", f"low-f-{digit}", " = "),
        ("auth_token_20260814", f"low-g-{digit}", "="),
        ("refresh_token_20260814", f"low-h-{digit}", ": "),
        ("credential_20260814", f"low-i-{digit}", " = "),
        (
            "vault_example_database_password_20260814",
            f"low-j-{digit}",
            ": ",
        ),
        ("vault_example_secret_key_20260814", f"low-k-{digit}", ": "),
        (
            "vault_example_backup_application_key_20260814",
            f"low-l-{digit}",
            ": ",
        ),
        (
            "vault_example_service_api_token_secret_20260814",
            f"low-m-{digit}",
            ": ",
        ),
    )
    lines = []
    expected = []
    for index, (key, value, operator) in enumerate(cases):
        quote = '"' if index % 2 == 0 else "'"
        lines.append(f"{key}{operator}{quote}{value}{quote}")
        expected.append(value)
    source = "😀 before\r\n雪 before\n" + "\r\n".join(lines)
    source += f"\npassword_20260814='{expected[0]}'"
    expected.append(expected[0])

    findings = scan_text(source)
    owned = [
        finding
        for finding in findings
        if finding["kind"] == "gitleaks:paste-scrubber-generic-secret-assignment"
    ]
    assert len(owned) == len(expected)
    assert [
        source.encode("utf-16-le")[
            finding["start"] * 2 : finding["end"] * 2
        ].decode("utf-16-le")
        for finding in owned
    ] == expected
    assert all(value not in repr(findings) for value in expected)


def test_compose_environment_assignments_use_owned_rule_with_exact_spans() -> None:
    from paste_scrubber.scanner import scan_text

    word = secrets.choice(("moss", "fern", "clay", "reed"))
    values = tuple(f"runtime-{word}-{index}" for index in range(4))
    source = (
        "😀 before\r\nservices:\n  example:\r\n    environment:\n"
        f"      - MYSQL_ROOT_PASSWORD={values[0]}\r\n"
        f"      - IPAM_DATABASE_PASS = '{values[1]}'\n"
        f'      MYSQL_ROOT_PASSWORD: "{values[2]}"\r\n'
        f"      IPAM_DATABASE_PASS: {values[3]}"
    )
    original = source[:]
    findings = scan_text(source)
    owned = [
        finding
        for finding in findings
        if finding["kind"] == "gitleaks:paste-scrubber-generic-secret-assignment"
    ]

    assert source == original
    assert len(owned) == len(values)
    expected_ranges = []
    for value in values:
        byte_start = source.encode().index(value.encode())
        character_start = len(source.encode()[:byte_start].decode())
        utf16_start = len(source[:character_start].encode("utf-16-le")) // 2
        expected_ranges.append((utf16_start, utf16_start + len(value)))
    assert [(item["start"], item["end"]) for item in owned] == expected_ranges
    assert all(value not in repr(findings) for value in values)


def test_compose_pass_metadata_and_unrelated_list_items_remain_negative() -> None:
    from paste_scrubber.scanner import scan_text

    source = "\n".join(
        (
            "PASS_COUNT=3",
            "PASS_THROUGH=false",
            "BYPASS_MODE=true",
            "PASSWORD_POLICY_ENABLED=true",
            "PASSWORD_MIN_LENGTH=16",
            "- PASS_COUNT=3",
            "- PASS_THROUGH=false",
            "- BYPASS_MODE: true",
            "- PASSWORD_POLICY_ENABLED=true",
            "- PASSWORD_MIN_LENGTH: 16",
            "- ordinary list content",
        )
    )
    findings = scan_text(source)
    assert not any(
        finding["kind"] == "gitleaks:paste-scrubber-generic-secret-assignment"
        for finding in findings
    )


def test_dated_assignment_metadata_and_identifiers_are_not_owned_secrets() -> None:
    from paste_scrubber.scanner import scan_text

    source = "\n".join(
        (
            "password_policy_20260814 = true",
            "password_min_length_20260814 = 16",
            "password_rotation_days_20260814 = 90",
            "secret_rotation_interval_20260814 = 30",
            "secret_scanning_enabled_20260814 = true",
            "client_secret_required_20260814 = false",
            "api_key_required_20260814 = false",
            "token_expiration_seconds_20260814 = 3600",
            "vault_example_backup_key_id_20260814 = low-id",
            "vault_example_service_client_id = low-client",
        )
    )
    findings = scan_text(source)
    assert not any(
        finding["kind"] == "gitleaks:paste-scrubber-generic-secret-assignment"
        for finding in findings
    )


def test_original_dated_vault_shape_preserves_policy_and_source() -> None:
    from paste_scrubber.scanner import scan_text

    digit = secrets.randbelow(10)
    secret_values = tuple(f"low-vault-{index}-{digit}" for index in range(5))
    private_material = secrets.token_urlsafe(64)
    source = "\n".join(
        (
            f'vault_example_service_api_token_secret_20260814: "{secret_values[0]}"',
            f'vault_example_secret_key_20260814: "{secret_values[1]}"',
            f'vault_example_database_password_20260814: "{secret_values[2]}"',
            'vault_example_backup_key_id_20260814: "low-identifier"',
            f'vault_example_backup_application_key_20260814: "{secret_values[3]}"',
            'vault_example_service_client_id: "low-client-identifier"',
            f'vault_example_service_client_secret: "{secret_values[4]}"',
            "vault_example_age_identity_20260814: |",
            "  -----BEGIN OPENSSH " + "PRIVATE KEY-----",
            f"  {private_material}",
            "  -----END OPENSSH " + "PRIVATE KEY-----",
        )
    )
    original = source[:]

    findings = scan_text(source)

    assert source == original
    owned = [
        finding
        for finding in findings
        if finding["kind"] == "gitleaks:paste-scrubber-generic-secret-assignment"
    ]
    assert len(owned) == len(secret_values)
    assert {
        source.encode("utf-16-le")[
            finding["start"] * 2 : finding["end"] * 2
        ].decode("utf-16-le")
        for finding in owned
    } == set(secret_values)
    assert not any(
        source[finding["start"] : finding["end"]]
        in {"low-identifier", "low-client-identifier"}
        for finding in findings
        if finding["kind"] == "gitleaks:paste-scrubber-generic-secret-assignment"
    )
    assert any(
        finding["kind"] in {"pem_private_key", "gitleaks:private-key"}
        for finding in findings
    )
    assert all(value not in repr(findings) for value in (*secret_values, private_material))
