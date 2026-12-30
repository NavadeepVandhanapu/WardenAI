from __future__ import annotations

import logging
import re
import threading
from typing import Any

logger = logging.getLogger(__name__)

_OCR_LOCK = threading.Lock()
_OCR_ENGINE: Any = None
_OCR_INIT_FAILED = False

IMAGE_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".bmp"})


def _get_ocr_engine() -> Any | None:
    """Lazy, thread-safe RapidOCR loader with graceful fallback."""
    global _OCR_ENGINE, _OCR_INIT_FAILED
    if _OCR_ENGINE is not None:
        return _OCR_ENGINE
    if _OCR_INIT_FAILED:
        return None
    with _OCR_LOCK:
        if _OCR_ENGINE is not None:
            return _OCR_ENGINE
        if _OCR_INIT_FAILED:
            return None
        try:
            from rapidocr_onnxruntime import RapidOCR

            _OCR_ENGINE = RapidOCR()
            return _OCR_ENGINE
        except Exception as exc:
            _OCR_INIT_FAILED = True
            logger.warning("RapidOCR unavailable; falling back to text-only extraction: %s", exc)
            return None


def extract_image_ocr(raw_bytes: bytes) -> tuple[str, int]:
    """Run OCR on a single image's raw bytes. Returns (extracted_text, line_count)."""
    engine = _get_ocr_engine()
    if engine is None or not raw_bytes:
        return "", 0
    try:
        result, _elapse = engine(raw_bytes)
        if not result:
            return "", 0
        lines: list[str] = []
        for item in result:
            if isinstance(item, (list, tuple)) and len(item) >= 2 and isinstance(item[1], str):
                txt = item[1].strip()
                if txt:
                    lines.append(txt)
        return "\n".join(lines), len(lines)
    except Exception as exc:
        logger.warning("Image OCR failed: %s", exc)
        return "", 0


def extract_pdf_with_ocr(
    raw_bytes: bytes,
    *,
    max_ocr_pages: int = 8,
    max_chars: int = 200000,
) -> tuple[str, dict[str, Any]]:
    """Extract selectable text from all PDF pages plus OCR on scanned/image-heavy pages.

    Returns (combined_text, metadata). Falls back cleanly if fitz/RapidOCR are absent.
    """
    meta: dict[str, Any] = {
        "pages_total": 0,
        "ocr_pages": 0,
        "ocr_lines": 0,
        "used_pymupdf": False,
    }
    try:
        import fitz  # PyMuPDF
    except Exception:
        return "", meta

    meta["used_pymupdf"] = True
    parts: list[str] = []
    ocr_engine = _get_ocr_engine()
    total_chars = 0

    try:
        doc = fitz.open(stream=raw_bytes, filetype="pdf")
    except Exception as exc:
        logger.warning("PyMuPDF could not open PDF: %s", exc)
        return "", meta

    try:
        meta["pages_total"] = len(doc)
        for idx, page in enumerate(doc, start=1):
            if total_chars >= max_chars:
                break
            page_text = (page.get_text("text") or "").strip()
            has_images = False
            try:
                has_images = len(page.get_images(full=False)) > 0
            except Exception:
                has_images = False

            block_lines: list[str] = []
            if page_text:
                block_lines.append(f"[Page {idx}]\n{page_text}")

            # Run OCR on scanned pages (<40 chars text) or pages containing images, up to budget
            needs_ocr = (len(page_text) < 40 and has_images) or (has_images and meta["ocr_pages"] < max_ocr_pages)
            if ocr_engine is not None and needs_ocr and meta["ocr_pages"] < max_ocr_pages:
                try:
                    pix = page.get_pixmap(dpi=150, alpha=False)
                    ocr_text, line_count = extract_image_ocr(pix.tobytes("png"))
                    if ocr_text:
                        meta["ocr_pages"] += 1
                        meta["ocr_lines"] += line_count
                        # Avoid duplicating text that is already present in selectable text
                        if len(page_text) < 40:
                            block_lines.append(f"[Page {idx} OCR]\n{ocr_text}")
                        else:
                            norm_page = re.sub(r"\s+", " ", page_text.lower())
                            novel = [
                                ln for ln in ocr_text.splitlines()
                                if len(ln.strip()) >= 4 and re.sub(r"\s+", " ", ln.lower()) not in norm_page
                            ]
                            if novel:
                                block_lines.append(f"[Page {idx} Image OCR]\n" + "\n".join(novel))
                except Exception as exc:
                    logger.warning("PDF page %d OCR failed: %s", idx, exc)

            if block_lines:
                chunk = "\n".join(block_lines)
                parts.append(chunk)
                total_chars += len(chunk)
    finally:
        doc.close()

    combined = "\n\n".join(parts)
    if len(combined) > max_chars:
        combined = combined[:max_chars]
    return combined, meta


_WORD_RE = re.compile(r"[a-z0-9]{2,}")
_STOP_WORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "what", "when", "where", "which", "who", "how", "why", "can", "you", "about",
        "into", "your", "have", "has", "had", "not", "but", "all", "any", "its", "our",
    }
)


def chunk_and_retrieve(
    text: str,
    query: str,
    *,
    max_chunks: int = 6,
    chunk_size: int = 1200,
    overlap: int = 150,
    passthrough_limit: int = 6000,
) -> str:
    """Return full text if short; otherwise retrieve the top-scoring overlapping chunks for query."""
    if not text or len(text) <= passthrough_limit:
        return text

    step = max(1, chunk_size - overlap)
    chunks: list[tuple[int, str]] = []
    idx = 0
    for start in range(0, len(text), step):
        piece = text[start : start + chunk_size].strip()
        if piece:
            chunks.append((idx, piece))
            idx += 1
        if start + chunk_size >= len(text):
            break

    if len(chunks) <= max_chunks:
        return text

    q_terms = {
        w for w in _WORD_RE.findall((query or "").lower())
        if w not in _STOP_WORDS
    }
    if not q_terms:
        return "\n\n---\n\n".join(c for _, c in chunks[:max_chunks])

    scored: list[tuple[float, int, str]] = []
    for c_idx, piece in chunks:
        low = piece.lower()
        words = _WORD_RE.findall(low)
        if not words:
            continue
        term_hits = sum(1 for t in q_terms if t in low)
        freq_bonus = sum(min(words.count(t), 3) for t in q_terms) * 0.25
        # Slight boost for front-matter/abstract/summary chunks on overview queries
        pos_bonus = 0.2 if c_idx < 3 else 0.0
        scored.append((term_hits + freq_bonus + pos_bonus, c_idx, piece))

    scored.sort(key=lambda x: (-x[0], x[1]))
    top = sorted(scored[:max_chunks], key=lambda x: x[1])
    return "\n\n---\n\n".join(piece for _, _, piece in top)
