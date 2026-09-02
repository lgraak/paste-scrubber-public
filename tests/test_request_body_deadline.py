from __future__ import annotations

import asyncio
import json
import socket
import threading

import httpx
from starlette.requests import Request
import uvicorn

import paste_scrubber.main as main_module
from paste_scrubber import __main__ as server_module


def make_request(receive) -> Request:
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/scan",
            "raw_path": b"/api/scan",
            "query_string": b"",
            "headers": [(b"content-type", b"application/json")],
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8000),
        },
        receive,
    )


def complete_receive(body: bytes):
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return receive


def stalled_receive(*, initial: bytes | None = None):
    blocker = asyncio.Event()
    initial_pending = initial is not None

    async def receive():
        nonlocal initial_pending
        if initial_pending:
            initial_pending = False
            return {
                "type": "http.request",
                "body": initial,
                "more_body": True,
            }
        await blocker.wait()
        raise AssertionError("stalled request unexpectedly resumed")

    return receive


def test_complete_normal_request_remains_supported(monkeypatch) -> None:
    monkeypatch.setattr(main_module, "scan_text", lambda text: ())

    response = asyncio.run(
        main_module.scan(make_request(complete_receive(b'{"text":"ordinary"}')))
    )

    assert response.secret_scan == {"status": "complete"}
    assert response.findings == []


def test_slow_incomplete_body_times_out_before_scanning(monkeypatch) -> None:
    scanner_called = False

    def unexpected_scan(text: str):
        nonlocal scanner_called
        scanner_called = True
        return ()

    monkeypatch.setattr(main_module, "REQUEST_BODY_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(main_module, "scan_text", unexpected_scan)

    response = asyncio.run(main_module.scan(make_request(stalled_receive())))

    assert response.status_code == 408
    assert response.headers["connection"] == "close"
    assert json.loads(response.body) == {
        "error": {
            "code": "request_body_timeout",
            "message": "Request body was not received within the 60-second limit.",
        }
    }
    assert scanner_called is False


def test_body_that_begins_then_stalls_has_the_same_content_free_timeout(
    monkeypatch,
) -> None:
    marker = b'PASTE_SCRUBBER_PARTIAL_BODY_5f9e2a'
    monkeypatch.setattr(main_module, "REQUEST_BODY_TIMEOUT_SECONDS", 0.05)

    response = asyncio.run(
        main_module.scan(
            make_request(stalled_receive(initial=b'{"text":"' + marker))
        )
    )

    assert response.status_code == 408
    assert marker not in response.body
    assert response.headers["connection"] == "close"


def test_body_completing_near_a_shortened_deadline_is_accepted(monkeypatch) -> None:
    monkeypatch.setattr(main_module, "REQUEST_BODY_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(main_module, "scan_text", lambda text: ())

    async def exercise():
        release = asyncio.Event()
        first = True

        async def receive():
            nonlocal first
            if first:
                first = False
                asyncio.get_running_loop().call_later(0.1, release.set)
                return {
                    "type": "http.request",
                    "body": b'{"text":"near',
                    "more_body": True,
                }
            await release.wait()
            return {
                "type": "http.request",
                "body": b' deadline"}',
                "more_body": False,
            }

        return await main_module.scan(make_request(receive))

    response = asyncio.run(exercise())

    assert response.secret_scan == {"status": "complete"}
    assert response.findings == []


def test_timed_out_slow_connections_close_and_legitimate_traffic_recovers(
    monkeypatch,
) -> None:
    monkeypatch.setattr(main_module, "REQUEST_BODY_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(main_module, "scan_text", lambda text: ())

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(server_module.CONNECTION_BACKLOG)
    port = listener.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(
            main_module.app,
            access_log=False,
            date_header=False,
            host="127.0.0.1",
            limit_concurrency=server_module.MAX_CONCURRENT_CONNECTIONS,
            lifespan="off",
            log_level="error",
            port=port,
            server_header=False,
        )
    )
    server.install_signal_handlers = lambda: None
    thread = threading.Thread(
        target=server.run,
        kwargs={"sockets": [listener]},
        daemon=True,
    )
    thread.start()

    clients: list[socket.socket] = []
    try:
        partial_request = (
            b"POST /api/scan HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 262144\r\n"
            b"Connection: keep-alive\r\n\r\n"
            b'{"text":"partial'
        )
        for _ in range(server_module.MAX_CONCURRENT_CONNECTIONS):
            connection = socket.create_connection(("127.0.0.1", port), timeout=2)
            connection.settimeout(3)
            connection.sendall(partial_request)
            clients.append(connection)

        responses = []
        for connection in clients:
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                response += chunk
            responses.append(response)

        timeout_responses = [response for response in responses if b" 408 " in response]
        assert timeout_responses
        assert all(
            b" 408 " in response or b" 503 " in response for response in responses
        )
        assert all(b"connection: close" in response.lower() for response in responses)

        for connection, response in zip(clients, responses, strict=True):
            remainder = b""
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                remainder += chunk
                assert len(remainder) < 4096
            if b" 408 " in response:
                assert b"request_body_timeout" in response + remainder

        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=2) as client:
            assert client.get("/").status_code == 200
            recovered = client.post("/api/scan", json={"text": "recovered"})
        assert recovered.status_code == 200
        assert recovered.json()["secret_scan"] == {"status": "complete"}
    finally:
        for connection in clients:
            connection.close()
        server.should_exit = True
        thread.join(timeout=5)
        listener.close()
        assert not thread.is_alive()
