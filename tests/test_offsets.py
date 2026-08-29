from __future__ import annotations

import pytest

from paste_scrubber.offsets import (
    build_utf16_offsets,
    codepoint_index_to_utf16,
    codepoint_span_to_utf16,
)


def test_request_scoped_utf16_offset_map_covers_every_boundary() -> None:
    assert build_utf16_offsets("Aé😀e\u0301\r\n") == (0, 1, 2, 4, 5, 6, 7, 8)


@pytest.mark.parametrize(
    ("text", "codepoint_index", "utf16_offset"),
    [
        ("ASCII", 5, 5),
        ("AéZ", 2, 2),
        ("A😀Z", 2, 3),
        ("Ae\u0301Z", 3, 3),
        ("Aé😀e\u0301Z", 6, 7),
    ],
)
def test_codepoint_index_to_utf16(
    text: str,
    codepoint_index: int,
    utf16_offset: int,
) -> None:
    assert codepoint_index_to_utf16(text, codepoint_index) == utf16_offset


def test_supplementary_and_combining_spans_use_browser_coordinates() -> None:
    text = "Aé😀e\u0301Z"

    assert codepoint_span_to_utf16(text, 2, 3) == (2, 4)
    assert codepoint_span_to_utf16(text, 3, 5) == (4, 6)


@pytest.mark.parametrize(("index",), [(-1,), (4,)])
def test_index_bounds_are_rejected(index: int) -> None:
    with pytest.raises(ValueError):
        codepoint_index_to_utf16("abc", index)


def test_reversed_span_is_rejected() -> None:
    with pytest.raises(ValueError):
        codepoint_span_to_utf16("abc", 2, 1)
