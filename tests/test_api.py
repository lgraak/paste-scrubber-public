from __future__ import annotations

import asyncio
import logging

import httpx
import pytest

import paste_scrubber.main as main_module
from paste_scrubber.gitleaks_client import GitleaksScannerError
from paste_scrubber.main import MAX_REQUEST_BODY_BYTES, app
from paste_scrubber.scanner import ScanCapacityError


class ASGIClient:
    def request(self, method: str, path: str, **kwargs) -> httpx.Response:
        async def send() -> httpx.Response:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
            ) as async_client:
                return await async_client.request(method, path, **kwargs)

        return asyncio.run(send())

    def get(self, path: str, **kwargs) -> httpx.Response:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs) -> httpx.Response:
        return self.request("POST", path, **kwargs)


client = ASGIClient()


def test_scan_capacity_failure_is_content_free_and_unsafe(monkeypatch, caplog) -> None:
    marker = "PASTE_SCRUBBER_CAPACITY_FAILURE_2c7d1a"

    def capacity_failure(text: str):
        raise ScanCapacityError

    monkeypatch.setattr(main_module, "scan_text", capacity_failure)
    with caplog.at_level(logging.ERROR):
        response = client.post("/api/scan", json={"text": marker})

    assert response.status_code == 503
    assert response.json() == {
        "secret_scan": {"status": "failed"},
        "error": {
            "code": "scan_capacity_exceeded",
            "message": (
                "The scan exceeded its safe finding limit. "
                "Treat this paste as unsafe."
            ),
        },
    }
    assert marker not in response.text
    assert marker not in caplog.text


def test_valid_scan_request_is_structured_and_does_not_echo_text(caplog) -> None:
    marker = "PASTE_SCRUBBER_API_SUCCESS_7d9a6f"
    header = "-----BEGIN " + "PRIVATE KEY-----"
    source = f"😀 {marker}\n{header}\nsynthetic body"

    with caplog.at_level(logging.INFO):
        response = client.post("/api/scan", json={"text": source})

    assert response.status_code == 200
    assert response.json() == {
        "secret_scan": {"status": "complete"},
        "findings": [
            {
                "kind": "pem_private_key",
                "severity": "high",
                "start": len(f"😀 {marker}\n".encode("utf-16-le")) // 2,
                "end": len(f"😀 {marker}\n{header}".encode("utf-16-le")) // 2,
            }
        ]
    }
    assert marker not in response.text
    assert header not in response.text
    assert marker not in caplog.text


def test_expanded_secret_findings_are_content_free_and_registered() -> None:
    tokens = (
        "ghp_" + "Ab3" * 12,
        "AKIA" + "A2B3C4D5E6F7G8H9",
        "AIza" + "Ab0_" * 8 + "Xy9",
        "Ab0" * 25 + "X" + "AZDO" + "Y9z4",
        (
            "eyJhbGciOiJIUzI1NiJ9."
            "eyJzdWIiOiJzeW50aGV0aWMifQ."
            + "Ab0_" * 10
            + "Xy9"
        ),
    )
    response = client.post("/api/scan", json={"text": "\n".join(tokens)})

    assert response.status_code == 200
    findings = response.json()["findings"]
    assert [finding["kind"] for finding in findings] == [
        "github_personal_access_token",
        "aws_access_key_id",
        "google_api_key",
        "azure_devops_pat",
        "gitleaks:jwt",
    ]
    assert all(
        set(finding) == {"kind", "severity", "start", "end"}
        for finding in findings
    )
    assert all(token not in response.text for token in tokens)


def test_gitleaks_assignment_finding_is_exact_and_content_free() -> None:
    value = "synthetic-yaml-api-value"
    source = f"café 😀 e\u0301lan\r\n  password: \"{value}\" # retained\r\n"
    start = len(source[: source.index(value)].encode("utf-16-le")) // 2

    response = client.post("/api/scan", json={"text": source})

    assert response.status_code == 200
    assert response.json() == {
        "secret_scan": {"status": "complete"},
        "findings": [
            {
                "kind": "gitleaks:paste-scrubber-generic-secret-assignment",
                "severity": "high",
                "start": start,
                "end": start + len(value),
            }
        ]
    }
    assert value not in response.text
    assert source not in response.text


def test_realistic_terminal_output_returns_secret_first_and_advisory_context() -> None:
    values = {
        "ipv4_rfc1918": "192.168.77.15",
        "windows_path": r"C:\ProgramData\App\config.yaml",
        "unc_path": r"\\server01\deploy",
        "email_address": "admin@example.test",
        "pem_private_key": "-----BEGIN " + "PRIVATE KEY-----",
    }
    source = (
        "café 😀 e\u0301lan 雪\r\n"
        f"Connecting to {values['ipv4_rfc1918']}...\r\n"
        f"Configuration loaded from {values['windows_path']}\n"
        f"Share: {values['unc_path']}\r\n"
        f"Contact: {values['email_address']}\n"
        "ERROR: Authorization token rejected\r\n"
        f"{values['pem_private_key']}\n"
    )

    response = client.post("/api/scan", json={"text": source})

    assert response.status_code == 200
    findings = response.json()["findings"]
    assert [finding["kind"] for finding in findings] == [
        "pem_private_key",
        "ipv4_rfc1918",
        "windows_path",
        "unc_path",
        "email_address",
    ]
    assert [finding["severity"] for finding in findings] == [
        "high",
        "informational",
        "informational",
        "informational",
        "informational",
    ]
    for finding in findings:
        value = values[finding["kind"]]
        expected_start = len(
            source[: source.index(value)].encode("utf-16-le")
        ) // 2
        assert (finding["start"], finding["end"]) == (
            expected_start,
            expected_start + len(value.encode("utf-16-le")) // 2,
        )
        assert value not in response.text
    assert all(
        set(finding) == {"kind", "severity", "start", "end"}
        for finding in findings
    )


def test_empty_text_is_valid_and_requests_are_stateless() -> None:
    first = client.post("/api/scan", json={"text": "first request"})
    second = client.post("/api/scan", json={"text": ""})

    assert first.json() == {"secret_scan": {"status": "complete"}, "findings": []}
    assert second.status_code == 200
    assert second.json() == {"secret_scan": {"status": "complete"}, "findings": []}


def test_oversized_request_is_rejected_without_echo(caplog) -> None:
    marker = "PASTE_SCRUBBER_OVERSIZED_319c8e"
    body = b'{"text":"' + marker.encode() + b"x" * MAX_REQUEST_BODY_BYTES + b'"}'

    with caplog.at_level(logging.INFO):
        response = client.post(
            "/api/scan",
            content=body,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 413
    assert response.json() == {
        "error": {
            "code": "request_too_large",
            "message": f"Request exceeds the {MAX_REQUEST_BODY_BYTES}-byte limit.",
        }
    }
    assert marker not in response.text
    assert marker not in caplog.text


def test_streamed_request_is_bounded_without_content_length() -> None:
    async def oversized_chunks():
        yield b'{"text":"'
        yield b"x" * MAX_REQUEST_BODY_BYTES
        yield b'"}'

    response = client.post(
        "/api/scan",
        content=oversized_chunks(),
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["error"]["code"] == "request_too_large"


def test_malformed_request_is_content_free(caplog) -> None:
    marker = "PASTE_SCRUBBER_MALFORMED_2b6dc4"

    with caplog.at_level(logging.INFO):
        response = client.post(
            "/api/scan",
            content=f'{{"text":"{marker}'.encode(),
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert marker not in response.text
    assert marker not in caplog.text


def test_validation_rejects_missing_extra_and_non_string_fields() -> None:
    invalid_bodies = ({}, {"text": "value", "other": True}, {"text": 7})

    for body in invalid_bodies:
        response = client.post("/api/scan", json=body)
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "invalid_request"


def test_non_json_request_is_rejected_before_body_processing(caplog) -> None:
    marker = "PASTE_SCRUBBER_WRONG_MEDIA_88f5b1"
    with caplog.at_level(logging.INFO):
        response = client.post(
            "/api/scan",
            content=marker,
            headers={"Content-Type": "text/plain"},
        )

    assert response.status_code == 415
    assert response.json()["error"]["code"] == "unsupported_media_type"
    assert marker not in response.text
    assert marker not in caplog.text


def test_internal_error_hides_content_and_exception_text(monkeypatch, caplog) -> None:
    marker = "PASTE_SCRUBBER_INTERNAL_a71d54"

    def failing_scanner(text: str):
        raise RuntimeError(f"scanner saw {text}")

    monkeypatch.setattr(main_module, "scan_text", failing_scanner)

    with caplog.at_level(logging.ERROR, logger="paste_scrubber"):
        response = client.post("/api/scan", json={"text": marker})

    assert response.status_code == 500
    assert response.json() == {
        "error": {
            "code": "scan_failed",
            "message": "The scan could not be completed.",
        }
    }
    assert marker not in response.text
    assert marker not in caplog.text
    assert "scan failed" in caplog.text


def test_primary_scanner_failure_is_distinct_from_a_clean_scan(
    monkeypatch, caplog
) -> None:
    marker = "PASTE_SCRUBBER_PRIMARY_FAILURE_38c61d"

    def failing_scanner(text: str):
        raise GitleaksScannerError("helper_timeout")

    monkeypatch.setattr(main_module, "scan_text", failing_scanner)
    with caplog.at_level(logging.ERROR, logger="paste_scrubber"):
        response = client.post("/api/scan", json={"text": marker})

    assert response.status_code == 503
    assert response.json() == {
        "secret_scan": {"status": "failed"},
        "error": {
            "code": "secret_scan_failed",
            "message": "Secret scan did not complete. Treat this paste as unsafe.",
        },
    }
    assert marker not in response.text
    assert marker not in caplog.text


@pytest.mark.parametrize(
    "source",
    [
        "$(printf command-looking); `whoami`; && exit 1",
        '<script>globalThis.pasteScrubberExecuted = true</script>',
        '<img src=x onerror="globalThis.pasteScrubberExecuted = true">',
        "Robert'); DROP TABLE scans;--",
        "../../../../etc/passwd ..\\..\\Windows\\System32",
        "header-value\r\nX-Injected: synthetic",
        "https://127.0.0.1:9/should-not-be-fetched",
        "nul:\u0000 bell:\u0007 bidi:\u202e emoji:😀 combining:e\u0301",
        ("a+a?" * 20_000) + "!",
    ],
    ids=[
        "shell",
        "script",
        "event-handler",
        "sql",
        "path-traversal",
        "crlf-header",
        "outbound-url",
        "unicode-controls",
        "regex-hostile",
    ],
)
def test_hostile_looking_source_remains_opaque_data(
    source,
    monkeypatch,
) -> None:
    observed: list[str] = []

    def record_source(text: str):
        observed.append(text)
        return ()

    monkeypatch.setattr(main_module, "scan_text", record_source)

    response = client.post("/api/scan", json={"text": source})

    assert response.status_code == 200
    assert response.json() == {"secret_scan": {"status": "complete"}, "findings": []}
    assert observed == [source]
    assert source not in response.text


@pytest.mark.parametrize(
    "source",
    [
        "$(touch /tmp/never) ; echo $HOME && whoami",
        '<script>globalThis.pwned=true</script><img src=x onerror=alert(1)>',
        "Robert'); DROP TABLE scans;--",
        "../../../../etc/passwd ..\\..\\Windows\\System32",
        "header: value\r\nX-Injected: yes\r\n\r\nbody",
        "https://127.0.0.1:9/should-not-be-fetched",
        "nul:\u0000 bell:\u0007 bidi:\u202e emoji:😀 combining:e\u0301",
        ("a+a?" * 20_000) + "!",
        " ".join(f"192.168.77.{index % 256}" for index in range(2_000)),
    ],
    ids=[
        "shell-real",
        "html-js-real",
        "sql-real",
        "path-real",
        "crlf-real",
        "url-real",
        "unicode-real",
        "regex-real",
        "dense-real",
    ],
)
def test_hostile_looking_source_completes_through_real_scanner(source) -> None:
    response = client.post("/api/scan", json={"text": source})

    assert response.status_code in {200, 503}
    if response.status_code == 200:
        assert response.json()["secret_scan"] == {"status": "complete"}
    else:
        assert response.json()["error"]["code"] == "scan_capacity_exceeded"
    assert source not in response.text


@pytest.mark.parametrize(
    "finding",
    [
        {"kind": "pem_private_key", "severity": "high", "start": -1, "end": 1},
        {"kind": "pem_private_key", "severity": "high", "start": 2, "end": 1},
        {"kind": "pem_private_key", "severity": "high", "start": 0, "end": 1_000},
        {"kind": "pem_private_key", "severity": "critical", "start": 0, "end": 1},
        {
            "kind": "pem_private_key",
            "severity": "informational",
            "start": 0,
            "end": 1,
        },
        {"kind": "ipv4_rfc1918", "severity": "high", "start": 0, "end": 1},
        {"kind": "unknown", "severity": "high", "start": 0, "end": 1},
        {"kind": "pem_private_key", "severity": "high", "start": 0},
        {
            "kind": "pem_private_key",
            "severity": "high",
            "start": 0,
            "end": 1,
            "value": "x",
        },
    ],
)
def test_invalid_detector_findings_fail_with_content_free_error(
    finding,
    monkeypatch,
    caplog,
) -> None:
    marker = "PASTE_SCRUBBER_INVALID_FINDING_f0499c"
    monkeypatch.setattr(main_module, "scan_text", lambda text: (finding,))

    with caplog.at_level(logging.ERROR, logger="paste_scrubber"):
        response = client.post("/api/scan", json={"text": f"{marker} abc"})

    assert response.status_code == 500
    assert response.json() == {
        "error": {
            "code": "scan_failed",
            "message": "The scan could not be completed.",
        }
    }
    assert marker not in response.text
    assert marker not in caplog.text


def test_valid_kind_must_also_be_configured(
    monkeypatch,
    caplog,
) -> None:
    marker = "PASTE_SCRUBBER_UNCONFIGURED_KIND_6fcd2a"
    monkeypatch.setattr(main_module, "REGISTERED_FINDING_KINDS", frozenset())
    monkeypatch.setattr(
        main_module,
        "scan_text",
        lambda text: (
            {
                "kind": "pem_private_key",
                "severity": "high",
                "start": 0,
                "end": 1,
            },
        ),
    )

    with caplog.at_level(logging.ERROR, logger="paste_scrubber"):
        response = client.post("/api/scan", json={"text": marker})

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "scan_failed"
    assert marker not in response.text
    assert marker not in caplog.text


def test_frontend_and_api_responses_disable_caching() -> None:
    page_response = client.get("/")
    asset_response = client.get("/assets/app.js")
    api_response = client.post("/api/scan", json={"text": ""})

    for response in (page_response, asset_response, api_response):
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["pragma"] == "no-cache"
        assert response.headers["x-content-type-options"] == "nosniff"


def test_interactive_api_documentation_is_not_exposed() -> None:
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404
