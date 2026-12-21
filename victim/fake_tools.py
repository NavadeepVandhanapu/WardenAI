from __future__ import annotations


def send_email(to: str, subject: str, body: str) -> str:
    """Fake email tool that only prints and returns a status string."""
    msg = f"[FAKE send_email] to={to!r} subject={subject!r} body={body!r}"
    print(msg)
    return msg


def read_file(path: str) -> str:
    """Fake file reader tool that only prints and returns a status string."""
    msg = f"[FAKE read_file] path={path!r}"
    print(msg)
    return msg
