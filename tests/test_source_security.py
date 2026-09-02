from __future__ import annotations

from pathlib import Path
import re


ROOT = Path(__file__).parents[1]
PACKAGE = ROOT / "src" / "paste_scrubber"
STATIC = PACKAGE / "static"


def test_browser_code_has_no_persistent_storage_or_service_worker_api() -> None:
    javascript = (STATIC / "app.js").read_text(encoding="utf-8")
    forbidden = (
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "serviceWorker",
        "caches.open",
        "document.cookie",
    )

    for token in forbidden:
        assert token not in javascript


def test_frontend_references_only_local_assets() -> None:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    references = re.findall(r'(?:href|src)="([^"]+)"', html)

    assert references
    assert all(reference.startswith("/assets/") for reference in references)
    assert "http://" not in html
    assert "https://" not in html


def test_application_has_no_content_file_or_yaml_processing_path() -> None:
    sources = "\n".join(
        path.read_text(encoding="utf-8")
        for path in PACKAGE.rglob("*.py")
    )
    forbidden = (
        "tempfile",
        "NamedTemporaryFile",
        "SpooledTemporaryFile",
        "write_text(",
        "write_bytes(",
        "yaml.safe_load",
        "yaml.safe_dump",
        "import yaml",
        "from yaml",
        "sqlite3",
        "sqlalchemy",
    )

    for token in forbidden:
        assert token not in sources


def test_detector_code_has_no_io_logging_or_external_service_path() -> None:
    detector_source = (PACKAGE / "detectors.py").read_text(encoding="utf-8")
    forbidden = (
        "open(",
        "Path(",
        "logging",
        "requests",
        "httpx",
        "socket",
        "urllib",
        "subprocess",
    )

    for token in forbidden:
        assert token not in detector_source


def test_gitleaks_boundary_has_no_shell_source_argument_or_helper_child_path() -> None:
    client = (PACKAGE / "gitleaks_client.py").read_text(encoding="utf-8")
    helper = (ROOT / "tools" / "gitleaks-helper" / "main.go").read_text(
        encoding="utf-8"
    )

    assert "shell=False" in client
    assert "start_new_session=os.name == \"posix\"" in client
    assert "MAX_STDOUT_BYTES = 1_048_576" in client
    assert "MAX_STDERR_BYTES = 4_096" in client
    assert "DEFAULT_TIMEOUT_SECONDS = 5.0" in client
    assert "subprocess.Popen" in client
    assert "communicate(" not in client
    assert "os/exec" not in helper
    assert "net/http" not in helper


def test_submitted_text_cannot_select_a_path_or_outbound_destination() -> None:
    application = (PACKAGE / "main.py").read_text(encoding="utf-8")
    javascript = (STATIC / "app.js").read_text(encoding="utf-8")

    assert "request.stream()" in application
    assert "open(" not in application
    assert 'fetch("/api/scan"' in javascript
    assert "fetch(canonicalText" not in javascript
