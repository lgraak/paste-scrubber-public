from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid

import httpx


ROOT = Path(__file__).parents[1]


def unused_local_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_until_ready(url: str, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output, _ = process.communicate()
            raise AssertionError(f"server exited before startup:\n{output}")
        try:
            response = httpx.get(url, timeout=0.25)
            if response.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    raise AssertionError("server did not become ready")


def test_runtime_request_creates_no_content_bearing_temp_file_or_log(tmp_path) -> None:
    marker = f"PASTE_SCRUBBER_RUNTIME_{uuid.uuid4().hex}"
    header = "-----BEGIN " + "PRIVATE KEY-----"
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
    submitted_values = (marker, header, *tokens)
    yaml_value = f"synthetic-yaml-{uuid.uuid4().hex}"
    yaml_assignment = f'password: "{yaml_value}"'
    context_values = (
        "192.168.77.15",
        r"C:\ProgramData\PasteScrubber\config.yaml",
        r"\\server01\deploy",
        "admin@example.test",
        "00:11:22:33:44:55",
        "550e8400-e29b-41d4-a716-446655440000",
    )
    submitted_values = (
        *submitted_values,
        yaml_value,
        yaml_assignment,
        *context_values,
    )
    port = unused_local_port()
    base_url = f"http://127.0.0.1:{port}"
    environment = os.environ.copy()
    environment.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT / "src"),
            "TEMP": str(tmp_path),
            "TMP": str(tmp_path),
        }
    )
    creation_flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    process = subprocess.Popen(
        [sys.executable, "-m", "paste_scrubber", "--port", str(port)],
        cwd=tmp_path,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=creation_flags,
    )

    try:
        wait_until_ready(base_url, process)
        success = httpx.post(
            f"{base_url}/api/scan",
            json={"text": "\n".join(submitted_values)},
            timeout=5,
        )
        malformed = httpx.post(
            f"{base_url}/api/scan",
            content=f'{{"text":"{marker}'.encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )

        assert success.status_code == 200
        assert {
            finding["kind"] for finding in success.json()["findings"]
        } == {
            "pem_private_key",
            "github_personal_access_token",
            "aws_access_key_id",
            "google_api_key",
            "azure_devops_pat",
                "gitleaks:jwt",
            "gitleaks:paste-scrubber-generic-secret-assignment",
            "ipv4_rfc1918",
            "windows_path",
            "unc_path",
            "email_address",
            "mac_address",
            "uuid",
        }
        assert all(value not in success.text for value in submitted_values)
        assert malformed.status_code == 422
    finally:
        process.terminate()
        try:
            output, _ = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate(timeout=10)

    assert all(value not in output for value in submitted_values)
    submitted_bytes = tuple(value.encode() for value in submitted_values)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            assert all(value not in content for value in submitted_bytes), path
