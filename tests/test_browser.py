from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import httpx
from playwright.sync_api import Page, sync_playwright
import pytest


ROOT = Path(__file__).parents[1]
BROWSER_CANDIDATES = (
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
)


def browser_executable() -> Path:
    configured = os.environ.get("PASTE_SCRUBBER_BROWSER_EXECUTABLE")
    if configured:
        candidate = Path(configured)
        if candidate.is_file():
            return candidate
        raise AssertionError("configured browser executable does not exist")
    for candidate in BROWSER_CANDIDATES:
        if candidate.exists():
            return candidate
    raise AssertionError("Chrome or Edge is required for browser acceptance tests")


def unused_local_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    working_directory = tmp_path_factory.mktemp("browser-server")
    port = unused_local_port()
    base_url = f"http://127.0.0.1:{port}"
    environment = os.environ.copy()
    environment.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT / "src"),
            "TEMP": str(working_directory),
            "TMP": str(working_directory),
        }
    )
    creation_flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    process = subprocess.Popen(
        [sys.executable, "-m", "paste_scrubber", "--port", str(port)],
        cwd=working_directory,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        creationflags=creation_flags,
    )

    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output, _ = process.communicate()
            pytest.fail(f"server exited before startup:\n{output}")
        try:
            if httpx.get(base_url, timeout=0.25).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    else:
        process.terminate()
        pytest.fail("server did not become ready")

    yield base_url

    process.terminate()
    try:
        output, _ = process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        output, _ = process.communicate(timeout=10)
    assert "Traceback" not in output


@pytest.fixture
def page(live_server) -> Page:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=str(browser_executable()),
            headless=True,
        )
        context = browser.new_context()
        page = context.new_page()
        page.goto(live_server, wait_until="networkidle")
        yield page
        context.close()
        browser.close()


def test_initial_state_and_browser_storage_are_empty(page: Page) -> None:
    assert page.locator("#source-text").input_value() == ""
    assert page.locator("#status").text_content() == ""
    assert page.locator("#findings").text_content() == ""
    assert page.locator("#show-context").is_checked()

    storage = page.evaluate(
        """async () => ({
            local: localStorage.length,
            session: sessionStorage.length,
            indexed: (await indexedDB.databases()).length,
            caches: (await window.caches.keys()).length,
            workers: (await navigator.serviceWorker.getRegistrations()).length,
            cookies: document.cookie,
        })"""
    )
    assert storage == {
        "local": 0,
        "session": 0,
        "indexed": 0,
        "caches": 0,
        "workers": 0,
        "cookies": "",
    }


@pytest.mark.parametrize(
    ("fixture", "expected_count"),
    [
        (
            "services:\r\n  app:\n\tenvironment:\r\n    # keep this comment\n    API_KEY: \"example-secret\"\r\n    BLOCK: |\n      line one\r\n        line two\n",
            1,
        ),
        ("alpha\t beta\n\n  indented  \r\n'quoted' \"mixed\"\nCAPS lower\n", 0),
        ("café 😀 e\u0301lan\nnaïve\t雪\n", 0),
    ],
)
def test_scan_preserves_canonical_browser_text_exactly(
    page: Page,
    fixture: str,
    expected_count: int,
) -> None:
    source = page.locator("#source-text")
    source.fill(fixture)
    canonical_before_scan = source.input_value()

    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()
    canonical_after_scan = source.input_value()

    assert canonical_after_scan == canonical_before_scan
    assert canonical_after_scan.encode("utf-8") == canonical_before_scan.encode("utf-8")
    if expected_count:
        assert page.locator("#finding-count").get_by_text(
            f"{expected_count} secret · 0 context"
        ).is_visible()
        assert page.locator("#findings").get_by_text(
            "Gitleaks secret (paste-scrubber-generic-secret-assignment): UTF-16 range",
            exact=False,
        ).is_visible()
        assert "example-secret" not in page.locator("#findings").text_content()
    else:
        assert page.locator("#findings").get_by_text("No findings returned.").is_visible()


def test_structured_findings_are_rendered_without_content_excerpt(page: Page) -> None:
    page.route(
        "**/api/scan",
        lambda route: route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(
                {
                    "secret_scan": {"status": "complete"},
                    "findings": [
                        {
                            "kind": "synthetic",
                            "severity": "high",
                            "start": 2,
                            "end": 4,
                        }
                    ]
                }
            ),
        ),
    )
    page.locator("#source-text").fill("Aé😀Z")

    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()

    assert page.locator("#finding-count").get_by_text(
        "1 secret · 0 context"
    ).is_visible()
    assert page.locator("#findings").get_by_text(
        "synthetic: UTF-16 range 2–4."
    ).is_visible()
    assert "😀" not in page.locator("#findings").text_content()


def test_html_and_script_looking_source_is_inert_text(page: Page) -> None:
    fixture = (
        '<script>globalThis.pasteScrubberExecuted = true</script>\n'
        '<img src=x onerror="globalThis.pasteScrubberExecuted = true">\n'
        '<a href="javascript:globalThis.pasteScrubberExecuted = true">link</a>'
    )
    source = page.locator("#source-text")
    source.fill(fixture)

    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()

    assert source.input_value() == fixture
    assert page.evaluate("() => globalThis.pasteScrubberExecuted") is None
    assert page.locator("#source-text script, #source-text img, #source-text a").count() == 0


def test_primary_scanner_failure_never_renders_a_clean_result(page: Page) -> None:
    page.route(
        "**/api/scan",
        lambda route: route.fulfill(
            status=503,
            content_type="application/json",
            body=json.dumps(
                {
                    "secret_scan": {"status": "failed"},
                    "error": {
                        "code": "secret_scan_failed",
                        "message": "Secret scan did not complete. Treat this paste as unsafe.",
                    },
                }
            ),
        ),
    )
    source = page.locator("#source-text")
    source.fill("failure marker remains in the canonical buffer")
    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Treat this paste as unsafe", exact=False).wait_for()

    assert source.input_value() == "failure marker remains in the canonical buffer"
    assert page.locator("#finding-count").text_content() == ""
    assert page.locator("#findings").text_content() == ""
    assert "0 secrets" not in page.locator("body").text_content()

    page.locator("#destroy-button").click()
    assert source.input_value() == ""
    assert page.locator("#status").text_content() == ""


def test_private_key_finding_displays_and_preserves_unicode_source(page: Page) -> None:
    source = page.locator("#source-text")
    header = "-----BEGIN " + "PRIVATE KEY-----"
    fixture = f"café 😀 e\u0301lan\n{header}\nnot-a-real-key"
    source.fill(fixture)
    canonical_before_scan = source.input_value()

    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()

    assert page.locator("#finding-count").get_by_text(
        "1 secret · 0 context"
    ).is_visible()
    assert page.locator("#findings").get_by_text(
        "pem private key: UTF-16 range 14–41."
    ).is_visible()
    assert source.input_value() == canonical_before_scan
    assert fixture not in page.locator("#findings").text_content()


def test_destroy_clears_input_findings_status_and_new_scan_state(page: Page) -> None:
    page.locator("#source-text").fill("destroy 192.168.77.15")
    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()
    page.locator("#show-context").uncheck()

    page.locator("#destroy-button").click()

    assert page.locator("#source-text").input_value() == ""
    assert page.locator("#status").text_content() == ""
    assert page.locator("#finding-count").text_content() == ""
    assert page.locator("#findings").text_content() == ""
    assert page.locator("#show-context").is_checked()

    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()
    assert page.locator("#source-text").input_value() == ""
    assert page.locator("#findings").get_by_text("No findings returned.").is_visible()


def test_destroy_prevents_late_scan_response_from_repopulating_state(page: Page) -> None:
    page.add_init_script(
        """(() => {
            const originalFetch = window.fetch.bind(window);
            window.fetch = (resource, options) => {
                if (resource !== '/api/scan') return originalFetch(resource, options);
                return new Promise((resolve) => { window.resolveDelayedScan = resolve; });
            };
        })();"""
    )
    page.reload(wait_until="networkidle")
    page.locator("#source-text").fill("in-flight content")
    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scanning…").wait_for()

    page.locator("#destroy-button").click()
    page.evaluate(
        """() => window.resolveDelayedScan(new Response(
            JSON.stringify({secret_scan: {status: 'complete'}, findings: [{kind: 'late', severity: 'high', start: 0, end: 1}]}),
            {status: 200, headers: {'Content-Type': 'application/json'}}
        ))"""
    )
    page.wait_for_timeout(50)

    assert page.locator("#source-text").input_value() == ""
    assert page.locator("#status").text_content() == ""
    assert page.locator("#findings").text_content() == ""


def test_refresh_returns_an_empty_workspace(page: Page) -> None:
    marker = "PASTE_SCRUBBER_REFRESH_64ab20 192.168.77.15"
    page.locator("#source-text").fill(marker)
    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()
    page.locator("#show-context").uncheck()

    page.reload(wait_until="networkidle")

    assert page.locator("#source-text").input_value() == ""
    assert page.locator("#status").text_content() == ""
    assert page.locator("#findings").text_content() == ""
    assert page.locator("#show-context").is_checked()


def test_context_toggle_hides_only_context_and_is_not_persisted(page: Page) -> None:
    context_values = " ".join(
        f"192.168.77.{index}" for index in range(1, 41)
    )
    header = "-----BEGIN " + "PRIVATE KEY-----"
    source = f"{context_values}\n{header}\nsynthetic body"
    page.locator("#source-text").fill(source)

    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()

    assert page.locator("#finding-count").get_by_text(
        "1 secret · 40 context"
    ).is_visible()
    assert page.locator(".secret-group").is_visible()
    assert page.locator(".secret-group .finding-high").count() == 1
    assert page.locator(".context-group").is_visible()
    assert page.locator(".context-group .finding-informational").count() == 40
    assert page.locator(".finding-group").nth(0).get_attribute("class") == (
        "finding-group secret-group"
    )
    secret_weight = page.locator(".secret-group .finding-high").evaluate(
        "element => Number.parseInt(getComputedStyle(element).fontWeight, 10)"
    )
    context_weight = page.locator(
        ".context-group .finding-informational"
    ).first.evaluate(
        "element => Number.parseInt(getComputedStyle(element).fontWeight, 10)"
    )
    assert secret_weight > context_weight
    assert page.locator(".secret-group").evaluate(
        "element => getComputedStyle(element).borderColor"
    ) != page.locator(".context-group").evaluate(
        "element => getComputedStyle(element).borderColor"
    )

    page.locator("#show-context").uncheck()

    assert page.locator(".secret-group").is_visible()
    assert page.locator(".secret-group .finding-high").count() == 1
    assert page.locator(".context-group").is_hidden()

    encrypted_header = "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----"
    rescanned_source = f"{source}\n{encrypted_header}"
    page.locator("#source-text").fill(rescanned_source)
    page.locator("#scan-button").click()
    page.locator(".secret-group .finding-high").nth(1).wait_for()
    assert page.locator("#finding-count").get_by_text(
        "2 secrets · 40 context"
    ).is_visible()
    assert page.locator(".context-group").is_hidden()
    assert page.locator("#source-text").input_value() == rescanned_source

    storage = page.evaluate(
        """async () => ({
            local: localStorage.length,
            session: sessionStorage.length,
            indexed: (await indexedDB.databases()).length,
            caches: (await window.caches.keys()).length,
            cookies: document.cookie,
        })"""
    )
    assert storage == {
        "local": 0,
        "session": 0,
        "indexed": 0,
        "caches": 0,
        "cookies": "",
    }


def test_browser_makes_no_request_outside_local_origin(page: Page, live_server: str) -> None:
    requested_urls: list[str] = []
    page.on("request", lambda request: requested_urls.append(request.url))
    page.reload(wait_until="networkidle")
    page.locator("#source-text").fill("offline-capable lifecycle")
    page.locator("#scan-button").click()
    page.locator("#status").get_by_text("Scan complete", exact=False).wait_for()

    assert requested_urls
    assert all(url.startswith(live_server) for url in requested_urls)
