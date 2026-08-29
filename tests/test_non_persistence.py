from __future__ import annotations

import os
from pathlib import Path
import secrets
import sqlite3
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

import httpx
from playwright.sync_api import BrowserContext, Page, sync_playwright

from paste_scrubber.main import MAX_REQUEST_BODY_BYTES


ROOT = Path(__file__).parents[1]
BROWSER_CANDIDATES = (
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
)
SOURCE_SURFACES = (
    ROOT / "src",
    ROOT / "tests",
    ROOT / "docs",
    ROOT / "README.md",
    ROOT / "pyproject.toml",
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


def new_markers(label: str) -> tuple[str, str, str]:
    neutral = f"PASTE_SCRUBBER_NP_{label}_{secrets.token_hex(16)}"
    secret = "ghp_" + secrets.token_hex(18)
    context = (
        f"np-{secrets.token_hex(8)}@"
        f"host-{secrets.token_hex(4)}.example.test"
    )
    return neutral, secret, context


def marker_patterns(markers: tuple[str, ...]) -> tuple[bytes, ...]:
    patterns: list[bytes] = []
    for marker in markers:
        patterns.extend(
            (
                marker.encode("utf-8"),
                marker.encode("utf-16-le"),
                marker.encode("utf-16-be"),
            )
        )
    return tuple(patterns)


def assert_markers_absent_from_bytes(
    content: bytes,
    markers: tuple[str, ...],
    surface: str,
) -> None:
    if any(pattern in content for pattern in marker_patterns(markers)):
        raise AssertionError(f"submitted marker found in {surface}")


def iter_surface_files(surface: Path):
    if surface.is_file():
        yield surface
        return
    for path in surface.rglob("*"):
        if path.is_file() and not path.is_symlink():
            yield path


def inventory_surfaces(surfaces: tuple[Path, ...]) -> dict[str, int]:
    inventory: dict[str, int] = {}
    for surface in surfaces:
        if not surface.exists():
            continue
        for path in iter_surface_files(surface):
            inventory[str(path.resolve())] = path.stat().st_size
    return inventory


def assert_markers_absent_from_surfaces(
    surfaces: tuple[Path, ...],
    markers: tuple[str, ...],
) -> None:
    __tracebackhide__ = True
    patterns = marker_patterns(markers)
    overlap = max(map(len, patterns)) - 1
    for surface in surfaces:
        if not surface.exists():
            continue
        for path in iter_surface_files(surface):
            previous = b""
            try:
                with path.open("rb") as handle:
                    while chunk := handle.read(1024 * 1024):
                        combined = previous + chunk
                        if any(pattern in combined for pattern in patterns):
                            raise AssertionError(
                                f"submitted marker found in controlled file {path}"
                            )
                        previous = combined[-overlap:] if overlap else b""
            except OSError as error:
                raise AssertionError(
                    f"controlled file could not be inspected: {path}"
                ) from error


def assert_web_data_has_no_marker_values(
    profile_directory: Path,
    markers: tuple[str, ...],
) -> None:
    __tracebackhide__ = True
    database = profile_directory / "Default" / "Web Data"
    if not database.is_file():
        raise AssertionError("controlled browser profile has no Default/Web Data")

    connection = sqlite3.connect(
        f"file:{database.as_posix()}?mode=ro",
        uri=True,
    )
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        inspected: list[tuple[str, str]] = []
        for table, column in (
            ("autofill_edge_field_values", "value"),
            ("autofill", "value"),
        ):
            if table not in tables:
                continue
            inspected.append((table, column))
            matching_rows = sum(
                connection.execute(
                    f'SELECT count(*) FROM "{table}" '
                    f'WHERE instr("{column}", ?) > 0',
                    (marker,),
                ).fetchone()[0]
                for marker in markers
            )
            if matching_rows:
                raise AssertionError(
                    "submitted marker found in Default/Web Data; "
                    f"table={table}; column={column}; matching_rows={matching_rows}"
                )
        if not inspected:
            raise AssertionError(
                "Default/Web Data has no recognized form-history value table"
            )
    finally:
        connection.close()


def unused_local_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_until_ready(url: str, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise AssertionError(
                "server exited before startup: "
                f"stdout={stdout!r}, stderr={stderr!r}"
            )
        try:
            if httpx.get(url, timeout=0.25).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    raise AssertionError("server did not become ready")


def start_server(
    controlled_root: Path,
    *,
    failure_mode: bool = False,
) -> tuple[subprocess.Popen[bytes], str, Path, Path]:
    working_directory = controlled_root / "application-working-directory"
    temporary_directory = controlled_root / "python-temporary-directory"
    working_directory.mkdir(parents=True)
    temporary_directory.mkdir(parents=True)
    port = unused_local_port()
    base_url = f"http://127.0.0.1:{port}"
    environment = os.environ.copy()
    environment.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT / "src"),
            "TEMP": str(temporary_directory),
            "TMP": str(temporary_directory),
            "TMPDIR": str(temporary_directory),
        }
    )
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--test-server",
        "failure" if failure_mode else "normal",
        str(port),
    ]
    creation_flags = 0
    if os.name == "nt":
        creation_flags = subprocess.CREATE_NO_WINDOW
    process = subprocess.Popen(
        command,
        cwd=working_directory,
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=creation_flags,
    )
    wait_until_ready(base_url, process)
    return process, base_url, working_directory, temporary_directory


def wait_until_port_closed(base_url: str) -> None:
    port = urlsplit(base_url).port
    assert port is not None
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with socket.socket() as client:
            client.settimeout(0.1)
            if client.connect_ex(("127.0.0.1", port)) != 0:
                return
        time.sleep(0.05)
    raise AssertionError("server listener remained open after process exit")


def stop_server(
    process: subprocess.Popen[bytes],
    base_url: str,
    *,
    graceful: bool,
) -> tuple[bytes, bytes]:
    if graceful:
        assert process.stdin is not None
        process.stdin.write(b"\n")
        process.stdin.flush()
    else:
        process.kill()
    try:
        stdout, stderr = process.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate(timeout=10)
        raise AssertionError("server did not stop within its shutdown deadline")
    wait_until_port_closed(base_url)
    if graceful:
        assert process.returncode == 0
        assert b"Shutting down" in stderr
        assert b"Finished server process" in stderr
    else:
        assert process.returncode != 0
    return stdout, stderr


def assert_content_free_responses(
    responses: tuple[httpx.Response, ...],
    markers: tuple[str, ...],
) -> None:
    for response in responses:
        assert_markers_absent_from_bytes(response.content, markers, "HTTP response")


def browser_storage(page: Page, context: BrowserContext) -> dict[str, object]:
    storage = page.evaluate(
        """async () => ({
            local: localStorage.length,
            session: sessionStorage.length,
            indexed: (await indexedDB.databases()).length,
            caches: (await window.caches.keys()).length,
            workers: (await navigator.serviceWorker.getRegistrations()).length,
            documentCookies: document.cookie,
        })"""
    )
    storage["contextCookies"] = len(context.cookies())
    return storage


def assert_browser_storage_empty(page: Page, context: BrowserContext) -> None:
    assert browser_storage(page, context) == {
        "local": 0,
        "session": 0,
        "indexed": 0,
        "caches": 0,
        "workers": 0,
        "documentCookies": "",
        "contextCookies": 0,
    }


def assert_empty_workspace(page: Page) -> None:
    assert page.locator("#source-text").input_value() == ""
    assert page.locator("#status").text_content() == ""
    assert page.locator("#finding-count").text_content() == ""
    assert page.locator("#findings").text_content() == ""
    assert page.locator("#show-context").is_checked()


def test_browser_web_data_does_not_store_submitted_value(tmp_path: Path) -> None:
    markers = (f"PASTE_SCRUBBER_NP_WEB_DATA_{secrets.token_hex(16)}",)
    server_root = tmp_path / "browser-runtime"
    process, base_url, working_directory, temporary_directory = start_server(
        server_root
    )
    profile_directory = tmp_path / "browser-profile"
    browser_temporary_directory = tmp_path / "browser-temporary-directory"
    browser_temporary_directory.mkdir()
    browser_environment = os.environ.copy()
    browser_environment.update(
        {
            "TEMP": str(browser_temporary_directory),
            "TMP": str(browser_temporary_directory),
            "TMPDIR": str(browser_temporary_directory),
        }
    )

    try:
        with sync_playwright() as playwright:
            context = playwright.chromium.launch_persistent_context(
                user_data_dir=str(profile_directory),
                executable_path=str(browser_executable()),
                headless=True,
                env=browser_environment,
            )
            page = context.pages[0] if context.pages else context.new_page()
            page.goto(base_url, wait_until="networkidle")
            page.locator("#source-text").fill(markers[0])
            page.locator("#scan-button").click()
            page.locator("#status").get_by_text(
                "Scan complete",
                exact=False,
            ).wait_for()
            if page.locator("#source-text").input_value() != markers[0]:
                raise AssertionError("browser working buffer changed during scan")
            page.locator("#destroy-button").click()
            assert_empty_workspace(page)
            context.close()

            reopened_context = playwright.chromium.launch_persistent_context(
                user_data_dir=str(profile_directory),
                executable_path=str(browser_executable()),
                headless=True,
                env=browser_environment,
            )
            reopened_page = (
                reopened_context.pages[0]
                if reopened_context.pages
                else reopened_context.new_page()
            )
            reopened_page.goto(base_url, wait_until="networkidle")
            assert_empty_workspace(reopened_page)
            reopened_context.close()
    finally:
        stdout, stderr = stop_server(process, base_url, graceful=True)

    assert_markers_absent_from_bytes(stdout, markers, "browser server stdout")
    assert_markers_absent_from_bytes(stderr, markers, "browser server stderr")
    assert not any(working_directory.iterdir())
    assert not any(temporary_directory.iterdir())
    assert_web_data_has_no_marker_values(profile_directory, markers)
    assert_markers_absent_from_surfaces(
        (profile_directory, browser_temporary_directory),
        markers,
    )


def test_complete_controlled_runtime_non_persistence(tmp_path: Path) -> None:
    scenario_markers = (
        new_markers("NO_FINDING"),
        new_markers("SECRET"),
        new_markers("CONTEXT"),
        new_markers("MIXED"),
        new_markers("MALFORMED"),
        new_markers("MEDIA"),
        new_markers("OVERSIZED"),
        new_markers("FAILURE"),
    )
    markers = tuple(marker for group in scenario_markers for marker in group)
    assert_markers_absent_from_surfaces(SOURCE_SURFACES, markers)
    assert inventory_surfaces((tmp_path,)) == {}
    assert_markers_absent_from_surfaces((tmp_path,), markers)

    normal_root = tmp_path / "normal-runtime"
    process, base_url, working_directory, temporary_directory = start_server(
        normal_root
    )
    no_finding, secret, context, mixed, malformed, media, oversized, _ = (
        scenario_markers
    )
    responses: list[httpx.Response] = []
    try:
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                json={"text": no_finding[0]},
                timeout=5,
            )
        )
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                json={"text": f"{secret[0]}\n{secret[1]}"},
                timeout=5,
            )
        )
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                json={"text": f"{context[0]}\n{context[2]}"},
                timeout=5,
            )
        )
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                json={"text": "\n".join(mixed)},
                timeout=5,
            )
        )
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                content=f'{{"text":"{malformed[0]}'.encode(),
                headers={"Content-Type": "application/json"},
                timeout=5,
            )
        )
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                content=media[0].encode(),
                headers={"Content-Type": "text/plain"},
                timeout=5,
            )
        )
        oversized_body = (
            b'{"text":"'
            + oversized[0].encode()
            + b"x" * MAX_REQUEST_BODY_BYTES
            + b'"}'
        )
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                content=oversized_body,
                headers={"Content-Type": "application/json"},
                timeout=5,
            )
        )
        responses.append(
            httpx.post(
                f"{base_url}/api/scan",
                json={"text": ""},
                timeout=5,
            )
        )
    finally:
        stdout, stderr = stop_server(process, base_url, graceful=True)

    assert [response.status_code for response in responses] == [
        200,
        200,
        200,
        200,
        422,
        415,
        413,
        200,
    ]
    assert responses[0].json() == {
        "secret_scan": {"status": "complete"}, "findings": []
    }
    assert [item["kind"] for item in responses[1].json()["findings"]] == [
        "gitleaks:github-pat"
    ]
    assert [item["kind"] for item in responses[2].json()["findings"]] == [
        "email_address"
    ]
    assert {item["kind"] for item in responses[3].json()["findings"]} == {
        "gitleaks:github-pat",
        "email_address",
    }
    assert responses[-1].json() == {
        "secret_scan": {"status": "complete"}, "findings": []
    }
    assert_content_free_responses(tuple(responses), markers)
    assert_markers_absent_from_bytes(stdout, markers, "application stdout")
    assert_markers_absent_from_bytes(stderr, markers, "application stderr")
    assert b"POST /api/scan" not in stdout + stderr
    assert not any(working_directory.iterdir())
    assert not any(temporary_directory.iterdir())

    failure_root = tmp_path / "failure-runtime"
    process, base_url, working_directory, temporary_directory = start_server(
        failure_root,
        failure_mode=True,
    )
    try:
        failure = httpx.post(
            f"{base_url}/api/scan",
            json={"text": "\n".join(scenario_markers[-1])},
            timeout=5,
        )
    finally:
        failure_stdout, failure_stderr = stop_server(
            process,
            base_url,
            graceful=True,
        )

    assert failure.status_code == 500
    assert failure.json() == {
        "error": {
            "code": "scan_failed",
            "message": "The scan could not be completed.",
        }
    }
    assert_content_free_responses((failure,), markers)
    assert_markers_absent_from_bytes(
        failure_stdout,
        markers,
        "failure application stdout",
    )
    assert_markers_absent_from_bytes(
        failure_stderr,
        markers,
        "failure application stderr",
    )
    assert b"scan failed" in failure_stderr
    assert not any(working_directory.iterdir())
    assert not any(temporary_directory.iterdir())
    assert_markers_absent_from_surfaces((tmp_path,), markers)
    assert inventory_surfaces((tmp_path,)) == {}


def test_browser_lifecycle_and_controlled_profile_non_persistence(
    tmp_path: Path,
) -> None:
    scenario_markers = (
        new_markers("BROWSER_DESTROY"),
        new_markers("BROWSER_IN_FLIGHT"),
        new_markers("BROWSER_REFRESH"),
    )
    markers = tuple(marker for group in scenario_markers for marker in group)
    assert_markers_absent_from_surfaces(SOURCE_SURFACES, markers)
    assert inventory_surfaces((tmp_path,)) == {}
    assert_markers_absent_from_surfaces((tmp_path,), markers)

    server_root = tmp_path / "browser-runtime"
    process, base_url, working_directory, temporary_directory = start_server(
        server_root
    )
    profile_directory = tmp_path / "browser-profile"
    browser_temporary_directory = tmp_path / "browser-temporary-directory"
    browser_temporary_directory.mkdir()
    requested_urls: list[str] = []
    browser_environment = os.environ.copy()
    browser_environment.update(
        {
            "TEMP": str(browser_temporary_directory),
            "TMP": str(browser_temporary_directory),
            "TMPDIR": str(browser_temporary_directory),
        }
    )

    try:
        with sync_playwright() as playwright:
            context = playwright.chromium.launch_persistent_context(
                user_data_dir=str(profile_directory),
                executable_path=str(browser_executable()),
                headless=True,
                env=browser_environment,
            )
            context.on(
                "request",
                lambda request: requested_urls.append(request.url),
            )
            page = context.pages[0] if context.pages else context.new_page()
            page.goto(base_url, wait_until="networkidle")
            assert_empty_workspace(page)
            assert_browser_storage_empty(page, context)

            destroy = scenario_markers[0]
            page.locator("#source-text").fill("\n".join(destroy))
            page.locator("#scan-button").click()
            page.locator("#status").get_by_text(
                "Scan complete",
                exact=False,
            ).wait_for()
            assert page.locator("#finding-count").get_by_text(
                "1 secret · 1 context"
            ).is_visible()
            page.locator("#show-context").uncheck()
            assert_browser_storage_empty(page, context)
            page.locator("#destroy-button").click()
            assert_empty_workspace(page)
            assert_browser_storage_empty(page, context)

            in_flight_page = context.new_page()
            in_flight_page.add_init_script(
                """(() => {
                    const originalFetch = window.fetch.bind(window);
                    window.fetch = (resource, options) => {
                        if (resource !== '/api/scan') {
                            return originalFetch(resource, options);
                        }
                        return new Promise((resolve) => {
                            window.resolveDelayedScan = resolve;
                        });
                    };
                })();"""
            )
            in_flight_page.goto(base_url, wait_until="networkidle")
            in_flight_page.locator("#source-text").fill(
                "\n".join(scenario_markers[1])
            )
            in_flight_page.locator("#scan-button").click()
            in_flight_page.locator("#status").get_by_text("Scanning…").wait_for()
            in_flight_page.locator("#destroy-button").click()
            in_flight_page.evaluate(
                """() => window.resolveDelayedScan(new Response(
                    JSON.stringify({secret_scan: {status: 'complete'}, findings: [{
                        kind: 'late', severity: 'high', start: 0, end: 1
                    }]}),
                    {status: 200, headers: {'Content-Type': 'application/json'}}
                ))"""
            )
            in_flight_page.wait_for_timeout(50)
            assert_empty_workspace(in_flight_page)
            assert_browser_storage_empty(in_flight_page, context)
            in_flight_page.close()

            refresh = scenario_markers[2]
            page.locator("#source-text").fill("\n".join(refresh))
            page.locator("#scan-button").click()
            page.locator("#status").get_by_text(
                "Scan complete",
                exact=False,
            ).wait_for()
            page.locator("#show-context").uncheck()
            page.reload(wait_until="networkidle")
            assert_empty_workspace(page)
            assert_browser_storage_empty(page, context)
            context.close()

            reopened_context = playwright.chromium.launch_persistent_context(
                user_data_dir=str(profile_directory),
                executable_path=str(browser_executable()),
                headless=True,
                env=browser_environment,
            )
            reopened_context.on(
                "request",
                lambda request: requested_urls.append(request.url),
            )
            reopened_page = (
                reopened_context.pages[0]
                if reopened_context.pages
                else reopened_context.new_page()
            )
            reopened_page.goto(base_url, wait_until="networkidle")
            assert_empty_workspace(reopened_page)
            assert_browser_storage_empty(reopened_page, reopened_context)
            reopened_context.close()
    finally:
        stdout, stderr = stop_server(process, base_url, graceful=True)

    assert requested_urls
    assert all(url.startswith(base_url) for url in requested_urls)
    assert_markers_absent_from_bytes(stdout, markers, "browser server stdout")
    assert_markers_absent_from_bytes(stderr, markers, "browser server stderr")
    assert b"POST /api/scan" not in stdout + stderr
    assert not any(working_directory.iterdir())
    assert not any(temporary_directory.iterdir())
    assert_web_data_has_no_marker_values(profile_directory, markers)
    assert_markers_absent_from_surfaces(
        (profile_directory, browser_temporary_directory, tmp_path),
        markers,
    )
    assert any(
        str(profile_directory.resolve()) in path
        for path in inventory_surfaces((tmp_path,))
    )


def test_forced_process_termination_leaves_no_controlled_marker(
    tmp_path: Path,
) -> None:
    markers = new_markers("FORCED_TERMINATION")
    assert_markers_absent_from_surfaces(SOURCE_SURFACES, markers)
    assert inventory_surfaces((tmp_path,)) == {}
    assert_markers_absent_from_surfaces((tmp_path,), markers)
    process, base_url, _, _ = start_server(tmp_path / "forced-runtime")
    try:
        response = httpx.post(
            f"{base_url}/api/scan",
            json={"text": "\n".join(markers)},
            timeout=5,
        )
        assert response.status_code == 200
        assert_content_free_responses((response,), markers)
    finally:
        stdout, stderr = stop_server(process, base_url, graceful=False)

    assert_markers_absent_from_bytes(stdout, markers, "forced-exit stdout")
    assert_markers_absent_from_bytes(stderr, markers, "forced-exit stderr")
    assert_markers_absent_from_surfaces((tmp_path,), markers)
    assert inventory_surfaces((tmp_path,)) == {}


def run_test_server(port: int, failure_mode: bool) -> None:
    import uvicorn

    import paste_scrubber.main as main_module

    if failure_mode:
        def fail_scan(_: str):
            raise RuntimeError("controlled synthetic scan failure")

        main_module.scan_text = fail_scan

    config = uvicorn.Config(
        main_module.app,
        host="127.0.0.1",
        port=port,
        access_log=False,
        limit_concurrency=16,
        backlog=64,
        server_header=False,
        date_header=False,
    )
    server = uvicorn.Server(config)

    def request_clean_shutdown() -> None:
        sys.stdin.buffer.read(1)
        server.should_exit = True

    threading.Thread(target=request_clean_shutdown, daemon=True).start()
    server.run()


if __name__ == "__main__":
    if (
        len(sys.argv) != 4
        or sys.argv[1] != "--test-server"
        or sys.argv[2] not in {"normal", "failure"}
    ):
        raise SystemExit("unsupported test-harness invocation")
    run_test_server(int(sys.argv[3]), sys.argv[2] == "failure")
