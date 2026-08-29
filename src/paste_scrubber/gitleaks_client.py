from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import threading
import time
from typing import BinaryIO, Literal


SCHEMA_VERSION = 2
GITLEAKS_VERSION = "v8.30.1"
MAX_SOURCE_BYTES = 262_144
MAX_FINDINGS = 8_192
MAX_STDOUT_BYTES = 1_048_576
MAX_STDERR_BYTES = 4_096
DEFAULT_TIMEOUT_SECONDS = 5.0
CONCURRENCY_WAIT_SECONDS = 0.25
DEFAULT_HELPER_PATH = Path("/usr/local/libexec/paste-scrubber-gitleaks-helper")
RULE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")


FailureCode = Literal[
    "helper_unavailable",
    "helper_timeout",
    "helper_abnormal_exit",
    "malformed_protocol",
    "unsupported_schema",
    "output_overflow",
    "invalid_span",
    "span_contract_failure",
    "concurrency_unavailable",
]


class GitleaksScannerError(Exception):
    def __init__(self, code: FailureCode):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class GitleaksFinding:
    rule_id: str
    byte_start: int
    byte_end: int
    utf16_start: int
    utf16_end: int


class _BoundedReader:
    def __init__(self, stream: BinaryIO, limit: int) -> None:
        self._stream = stream
        self._limit = limit
        self.data = bytearray()
        self.overflow = threading.Event()

    def run(self) -> None:
        try:
            while chunk := self._stream.read(min(65_536, self._limit + 1 - len(self.data))):
                self.data.extend(chunk)
                if len(self.data) > self._limit:
                    self.overflow.set()
                    return
        except OSError:
            return
        finally:
            try:
                self._stream.close()
            except OSError:
                pass


def _write_stdin(stream: BinaryIO, source: bytes) -> None:
    try:
        stream.write(source)
        stream.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _terminate_process_tree(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
    else:
        process.terminate()
    try:
        process.wait(timeout=0.25)
        return
    except subprocess.TimeoutExpired:
        pass
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
    else:
        process.kill()
    process.wait()


def _utf8_boundary_map(text: str) -> dict[int, int]:
    result = {0: 0}
    byte_offset = 0
    utf16_offset = 0
    for character in text:
        byte_offset += len(character.encode("utf-8"))
        utf16_offset += 2 if ord(character) > 0xFFFF else 1
        result[byte_offset] = utf16_offset
    return result


def _require_int(record: dict[str, object], key: str) -> int:
    value = record.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise GitleaksScannerError("malformed_protocol")
    return value


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate protocol key")
        result[key] = value
    return result


def validate_response(source: str, source_bytes: bytes, raw: bytes) -> tuple[GitleaksFinding, ...]:
    try:
        payload = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise GitleaksScannerError("malformed_protocol") from error
    if not isinstance(payload, dict):
        raise GitleaksScannerError("malformed_protocol")
    allowed_keys = {
        "schema_version",
        "gitleaks_version",
        "finding_count",
        "rule_counts",
        "findings",
        "error",
    }
    if not set(payload) <= allowed_keys:
        raise GitleaksScannerError("malformed_protocol")
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise GitleaksScannerError("unsupported_schema")
    if payload.get("error"):
        if set(payload) != {"schema_version", "error"}:
            raise GitleaksScannerError("malformed_protocol")
        if payload.get("error") == "span_contract_failed":
            raise GitleaksScannerError("span_contract_failure")
        raise GitleaksScannerError("helper_abnormal_exit")
    if payload.get("gitleaks_version") != GITLEAKS_VERSION:
        raise GitleaksScannerError("malformed_protocol")

    records = payload.get("findings", [])
    finding_count = payload.get("finding_count", 0)
    rule_counts = payload.get("rule_counts", [])
    if (
        not isinstance(records, list)
        or not isinstance(finding_count, int)
        or isinstance(finding_count, bool)
        or finding_count != len(records)
        or finding_count > MAX_FINDINGS
        or not isinstance(rule_counts, list)
    ):
        raise GitleaksScannerError("malformed_protocol")

    boundaries = _utf8_boundary_map(source)
    actual_counts: Counter[str] = Counter()
    findings: list[GitleaksFinding] = []
    previous_key: tuple[int, int, str] | None = None
    for item in records:
        if not isinstance(item, dict) or set(item) != {
            "rule_id", "byte_start", "byte_end", "utf16_start", "utf16_end"
        }:
            raise GitleaksScannerError("malformed_protocol")
        rule_id = item.get("rule_id")
        if not isinstance(rule_id, str) or RULE_ID.fullmatch(rule_id) is None:
            raise GitleaksScannerError("malformed_protocol")
        byte_start = _require_int(item, "byte_start")
        byte_end = _require_int(item, "byte_end")
        utf16_start = _require_int(item, "utf16_start")
        utf16_end = _require_int(item, "utf16_end")
        if not (0 <= byte_start < byte_end <= len(source_bytes)):
            raise GitleaksScannerError("invalid_span")
        if byte_start not in boundaries or byte_end not in boundaries:
            raise GitleaksScannerError("invalid_span")
        if (
            boundaries[byte_start] != utf16_start
            or boundaries[byte_end] != utf16_end
            or not (0 <= utf16_start < utf16_end)
        ):
            raise GitleaksScannerError("invalid_span")
        selected = source_bytes[byte_start:byte_end]
        if selected.decode("utf-8").encode("utf-8") != selected:
            raise GitleaksScannerError("invalid_span")
        ordering_key = (byte_start, byte_end, rule_id)
        if previous_key is not None and ordering_key < previous_key:
            raise GitleaksScannerError("malformed_protocol")
        previous_key = ordering_key
        actual_counts[rule_id] += 1
        findings.append(GitleaksFinding(rule_id, byte_start, byte_end, utf16_start, utf16_end))

    declared_counts: Counter[str] = Counter()
    previous_rule_id: str | None = None
    for item in rule_counts:
        if not isinstance(item, dict) or set(item) != {"rule_id", "count"}:
            raise GitleaksScannerError("malformed_protocol")
        rule_id = item.get("rule_id")
        count = item.get("count")
        if (
            not isinstance(rule_id, str)
            or RULE_ID.fullmatch(rule_id) is None
            or not isinstance(count, int)
            or isinstance(count, bool)
            or count <= 0
            or (previous_rule_id is not None and rule_id <= previous_rule_id)
        ):
            raise GitleaksScannerError("malformed_protocol")
        previous_rule_id = rule_id
        declared_counts[rule_id] = count
    if declared_counts != actual_counts:
        raise GitleaksScannerError("malformed_protocol")
    return tuple(findings)


class GitleaksClient:
    def __init__(
        self,
        helper_path: Path | None = None,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        concurrency: int = 1,
        helper_command: tuple[str, ...] | None = None,
    ) -> None:
        configured = os.environ.get("PASTE_SCRUBBER_GITLEAKS_HELPER")
        self.helper_path = helper_path or (Path(configured) if configured else DEFAULT_HELPER_PATH)
        self.timeout_seconds = timeout_seconds
        self._slots = threading.BoundedSemaphore(concurrency)
        self._helper_command = helper_command

    def scan(self, source: str) -> tuple[GitleaksFinding, ...]:
        source_bytes = source.encode("utf-8")
        if len(source_bytes) > MAX_SOURCE_BYTES:
            raise GitleaksScannerError("span_contract_failure")
        if not self._slots.acquire(timeout=CONCURRENCY_WAIT_SECONDS):
            raise GitleaksScannerError("concurrency_unavailable")
        try:
            return self._scan_acquired(source, source_bytes)
        finally:
            self._slots.release()

    def _scan_acquired(self, source: str, source_bytes: bytes) -> tuple[GitleaksFinding, ...]:
        command = self._helper_command or (str(self.helper_path),)
        executable_path = Path(command[0])
        if not executable_path.is_absolute() or not executable_path.is_file():
            raise GitleaksScannerError("helper_unavailable")
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        environment = {"GOMAXPROCS": "1"}
        if os.name == "nt" and "SystemRoot" in os.environ:
            environment["SystemRoot"] = os.environ["SystemRoot"]
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=executable_path.parent,
                env=environment,
                shell=False,
                close_fds=True,
                start_new_session=os.name == "posix",
                creationflags=creationflags,
            )
        except OSError as error:
            raise GitleaksScannerError("helper_unavailable") from error
        assert process.stdin is not None and process.stdout is not None and process.stderr is not None
        stdout = _BoundedReader(process.stdout, MAX_STDOUT_BYTES)
        stderr = _BoundedReader(process.stderr, MAX_STDERR_BYTES)
        threads = [
            threading.Thread(target=_write_stdin, args=(process.stdin, source_bytes), daemon=True),
            threading.Thread(target=stdout.run, daemon=True),
            threading.Thread(target=stderr.run, daemon=True),
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + self.timeout_seconds
        failure: FailureCode | None = None
        while process.poll() is None:
            if stdout.overflow.is_set() or stderr.overflow.is_set():
                failure = "output_overflow"
                break
            if time.monotonic() >= deadline:
                failure = "helper_timeout"
                break
            time.sleep(0.005)
        if failure is not None:
            _terminate_process_tree(process)
        else:
            process.wait()
        for thread in threads:
            thread.join(timeout=0.5)
        if failure is not None:
            raise GitleaksScannerError(failure)
        if stdout.overflow.is_set() or stderr.overflow.is_set():
            raise GitleaksScannerError("output_overflow")
        if stderr.data:
            raise GitleaksScannerError("helper_abnormal_exit")
        if process.returncode != 0:
            if stdout.data:
                try:
                    validate_response(source, source_bytes, bytes(stdout.data))
                except GitleaksScannerError as error:
                    raise error
            raise GitleaksScannerError("helper_abnormal_exit")
        return validate_response(source, source_bytes, bytes(stdout.data))
