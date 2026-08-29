from __future__ import annotations

import argparse

import uvicorn

MAX_CONCURRENT_CONNECTIONS = 16
CONNECTION_BACKLOG = 64


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Paste Scrubber locally.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8000, type=int)
    args = parser.parse_args()

    uvicorn.run(
        "paste_scrubber.main:app",
        host=args.host,
        port=args.port,
        access_log=False,
        limit_concurrency=MAX_CONCURRENT_CONNECTIONS,
        backlog=CONNECTION_BACKLOG,
        server_header=False,
        date_header=False,
    )


if __name__ == "__main__":
    main()
