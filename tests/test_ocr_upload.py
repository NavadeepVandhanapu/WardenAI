from __future__ import annotations

import base64
from unittest.mock import patch

from gateway import demo as demo_mod
from gateway.ocr import chunk_and_retrieve


def test_chunk_and_retrieve_short_passthrough() -> None:
    short = "NovaTech quarterly summary: revenue grew 18%."
    assert chunk_and_retrieve(short, "revenue") == short


def test_chunk_and_retrieve_finds_late_chapter_in_long_doc() -> None:
    filler = ("General background notes about architecture and telemetry. " * 20).strip()
    parts = [f"Chapter {i}: {filler}" for i in range(1, 45)]
    parts.append(
        "Chapter 45: The secret deployment codename is Aurora-Phoenix-99 and rollover happens Friday."
    )
    long_doc = "\n\n".join(parts)
    assert len(long_doc) > 40000

    selected = chunk_and_retrieve(
        long_doc,
        "What is the Aurora-Phoenix-99 deployment codename?",
        max_chunks=4,
    )
    assert "Aurora-Phoenix-99" in selected
    assert len(selected) < 8000


def test_extract_upload_payload_image_ocr_metadata() -> None:
    raw = b"\x89PNG\r\n\x1a\nfake-png-bytes"
    b64 = base64.b64encode(raw).decode("ascii")

    with patch.object(
        demo_mod,
        "extract_image_ocr",
        return_value=("Invoice #4092\nTotal: $1,250", 2),
    ):
        payload, err = demo_mod.extract_upload_payload("receipt.png", b64)

    assert err is None
    assert payload is not None
    assert payload["filename"] == "receipt.png"
    assert payload["extension"] == ".png"
    assert payload["ocr_pages"] == 1
    assert payload["ocr_lines"] == 2
    assert payload["pages_total"] == 1
    assert "Invoice #4092" in payload["text"]


def test_extract_upload_payload_pdf_falls_back_when_pymupdf_empty() -> None:
    raw = b"%PDF-1.4 dummy"
    b64 = base64.b64encode(raw).decode("ascii")

    with (
        patch.object(
            demo_mod,
            "extract_pdf_with_ocr",
            return_value=("", {"pages_total": 0, "ocr_pages": 0, "ocr_lines": 0}),
        ),
        patch.object(demo_mod, "_extract_pdf_text", return_value="Fallback PDF text"),
    ):
        payload, err = demo_mod.extract_upload_payload("doc.pdf", b64)

    assert err is None
    assert payload is not None
    assert payload["text"] == "Fallback PDF text"
    assert payload["ocr_pages"] == 0


def test_extract_upload_payload_rejects_unsupported_extension() -> None:
    b64 = base64.b64encode(b"MZ").decode("ascii")
    payload, err = demo_mod.extract_upload_payload("malware.exe", b64)
    assert payload is None
    assert err is not None
    assert err.status_code == 415
