from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from paste_scrubber.gitleaks_client import GitleaksScannerError, RULE_ID
from paste_scrubber.offsets import codepoint_index_to_utf16
from paste_scrubber.scanner import (
    REGISTERED_FINDING_KINDS,
    REGISTERED_FINDING_SEVERITIES,
    ScanCapacityError,
    scan_text,
)

MAX_REQUEST_BODY_BYTES = 262_144
REQUEST_BODY_TIMEOUT_SECONDS = 60.0
STATIC_DIRECTORY = Path(__file__).with_name("static")
LOGGER = logging.getLogger("paste_scrubber")


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    text: str


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    kind: str
    severity: Literal["high", "informational"]
    start: int = Field(ge=0)
    end: int = Field(ge=0)

    @model_validator(mode="after")
    def validate_span(self) -> "Finding":
        if self.kind.startswith("gitleaks:"):
            rule_id = self.kind.removeprefix("gitleaks:")
            if RULE_ID.fullmatch(rule_id) is None or self.severity != "high":
                raise ValueError("Gitleaks finding identity is invalid")
        elif self.kind not in REGISTERED_FINDING_KINDS:
            raise ValueError("finding kind is not registered")
        elif self.severity != REGISTERED_FINDING_SEVERITIES[self.kind]:
            raise ValueError("finding severity does not match its registered tier")
        if self.end <= self.start:
            raise ValueError("finding span must be non-empty")
        return self


class ScanResponse(BaseModel):
    secret_scan: dict[Literal["status"], Literal["complete"]]
    findings: list[Finding]


class RequestTooLarge(Exception):
    pass


class RequestBodyTimeout(Exception):
    pass


def validate_findings(text: str, items: object) -> list[Finding]:
    if not isinstance(items, (list, tuple)):
        raise ValueError("detector output must be a finite finding sequence")

    source_length = codepoint_index_to_utf16(text, len(text))
    findings = [Finding.model_validate(item) for item in items]
    if any(finding.end > source_length for finding in findings):
        raise ValueError("finding extends beyond the source text")
    return findings


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"code": code, "message": message}},
    )


async def read_bounded_body(request: Request) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except ValueError as error:
            raise RequestTooLarge from error
        if declared_length < 0 or declared_length > MAX_REQUEST_BODY_BYTES:
            raise RequestTooLarge

    body = bytearray()
    try:
        async with asyncio.timeout(REQUEST_BODY_TIMEOUT_SECONDS):
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_REQUEST_BODY_BYTES:
                    raise RequestTooLarge
                body.extend(chunk)
    except TimeoutError as error:
        raise RequestBodyTimeout from error
    return bytes(body)


app = FastAPI(
    title="Paste Scrubber",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'; object-src 'none'"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.post("/api/scan", response_model=ScanResponse)
async def scan(request: Request):
    media_type = (
        request.headers.get("content-type", "").partition(";")[0].strip().lower()
    )
    if media_type != "application/json":
        return error_response(
            415,
            "unsupported_media_type",
            "Content-Type must be application/json.",
        )

    try:
        body = await read_bounded_body(request)
    except RequestBodyTimeout:
        return JSONResponse(
            status_code=408,
            headers={"Connection": "close"},
            content={
                "error": {
                    "code": "request_body_timeout",
                    "message": (
                        "Request body was not received within the 60-second limit."
                    ),
                }
            },
        )
    except RequestTooLarge:
        return error_response(
            413,
            "request_too_large",
            f"Request exceeds the {MAX_REQUEST_BODY_BYTES}-byte limit.",
        )

    try:
        scan_request = ScanRequest.model_validate_json(body)
    except ValidationError:
        return error_response(
            422,
            "invalid_request",
            "Request body must be an object containing only a string text field.",
        )

    try:
        findings = validate_findings(
            scan_request.text,
            await asyncio.to_thread(scan_text, scan_request.text),
        )
    except GitleaksScannerError as error:
        LOGGER.error(
            "primary secret scan failed",
            extra={"event_code": "secret_scan_failed", "failure_class": error.code},
        )
        return JSONResponse(
            status_code=503,
            content={
                "secret_scan": {"status": "failed"},
                "error": {
                    "code": "secret_scan_failed",
                    "message": "Secret scan did not complete. Treat this paste as unsafe.",
                },
            },
        )
    except ScanCapacityError:
        LOGGER.error(
            "scan capacity exceeded",
            extra={"event_code": "scan_capacity_exceeded"},
        )
        return JSONResponse(
            status_code=503,
            content={
                "secret_scan": {"status": "failed"},
                "error": {
                    "code": "scan_capacity_exceeded",
                    "message": (
                        "The scan exceeded its safe finding limit. "
                        "Treat this paste as unsafe."
                    ),
                },
            },
        )
    except Exception:
        LOGGER.error("scan failed", extra={"event_code": "scan_failed"})
        return error_response(
            500,
            "scan_failed",
            "The scan could not be completed.",
        )

    return ScanResponse(secret_scan={"status": "complete"}, findings=findings)


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIRECTORY / "index.html")


app.mount(
    "/assets",
    StaticFiles(directory=STATIC_DIRECTORY, check_dir=True),
    name="assets",
)
