from __future__ import annotations

from paste_scrubber import __main__


def test_local_server_enforces_connection_bounds_and_content_free_access_logs(
    monkeypatch,
) -> None:
    captured: dict[str, object] = {}

    def capture_run(app, **kwargs) -> None:
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setattr(__main__.uvicorn, "run", capture_run)
    monkeypatch.setattr("sys.argv", ["paste-scrubber"])

    __main__.main()

    assert captured["app"] == "paste_scrubber.main:app"
    assert captured["host"] == "127.0.0.1"
    assert captured["limit_concurrency"] == 16
    assert captured["backlog"] == 64
    assert captured["access_log"] is False
