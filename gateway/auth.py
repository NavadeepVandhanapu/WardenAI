from __future__ import annotations

import hmac
import os

from fastapi.responses import JSONResponse


def verify_admin_key(provided_key: str | None) -> bool:
    """Constant-time check of X-Warden-Key against WARDEN_ADMIN_KEY; denies when unset."""
    expected = os.getenv("WARDEN_ADMIN_KEY", "")
    if not expected:
        return False
    if not isinstance(provided_key, str) or not provided_key:
        return False
    return hmac.compare_digest(
        provided_key.encode("utf-8"),
        expected.encode("utf-8"),
    )


def unauthorized_response() -> JSONResponse:
    """Generic 401 response that never leaks or reflects any key."""
    return JSONResponse(status_code=401, content={"error": "Unauthorized"})
