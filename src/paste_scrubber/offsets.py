from __future__ import annotations


def build_utf16_offsets(text: str) -> tuple[int, ...]:
    """Build request-scoped browser UTF-16 offsets for every code-point boundary."""
    offsets = [0]
    for character in text:
        offsets.append(offsets[-1] + (2 if ord(character) > 0xFFFF else 1))
    return tuple(offsets)


def codepoint_index_to_utf16(text: str, index: int) -> int:
    """Convert a Python code-point index to a browser UTF-16 code-unit offset."""
    if index < 0 or index > len(text):
        raise ValueError("code-point index is outside the source text")

    return len(text[:index].encode("utf-16-le")) // 2


def codepoint_span_to_utf16(text: str, start: int, end: int) -> tuple[int, int]:
    """Convert a half-open Python code-point span to half-open UTF-16 offsets."""
    if end < start:
        raise ValueError("span end precedes span start")

    return (
        codepoint_index_to_utf16(text, start),
        codepoint_index_to_utf16(text, end),
    )
