import base64
import json
from typing import Any


def b64url_decode(s: str) -> bytes:
    s = s.replace('-', '+').replace('_', '/')
    return base64.b64decode(s + '=' * (4 - len(s) % 4))


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def decode_token(token: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Split and decode a JWT without verifying the signature."""
    parts = token.strip().split('.')
    if len(parts) not in (2, 3):
        raise ValueError(f"Expected 2 or 3 dot-separated parts, got {len(parts)}")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    sig = parts[2] if len(parts) == 3 else ''
    return header, payload, sig
