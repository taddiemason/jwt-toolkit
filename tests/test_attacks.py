"""
Basic test suite for jwt-toolkit attack modules.
Run with: python tests/test_attacks.py
"""
import hashlib
import hmac
import json
import os
import pathlib
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from attacks.utils import b64url_decode, b64url_encode, decode_token
from attacks.alg_none import generate_alg_none_tokens
from attacks.bruteforce import bruteforce_hs256
from attacks.decode import scan
from attacks.forge import forge_token
from attacks.kid_inject import generate_kid_payloads


# ── helpers ──────────────────────────────────────────────────────────────────

def _make_hs256(payload: dict, secret: str, header_extra: dict | None = None) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    if header_extra:
        header.update(header_extra)
    h = b64url_encode(json.dumps(header, separators=(',', ':')).encode())
    p = b64url_encode(json.dumps(payload, separators=(',', ':')).encode())
    signing_input = f"{h}.{p}"
    sig = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(sig)}"


def _verify_hs256(token: str, secret: str) -> bool:
    parts = token.split('.')
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    expected = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return hmac.compare_digest(expected, b64url_decode(parts[2]))


# ── tests ────────────────────────────────────────────────────────────────────

def test_decode_token():
    token = _make_hs256({"sub": "1234", "role": "user"}, "s3cr3t")
    header, payload, sig = decode_token(token)
    assert header["alg"] == "HS256"
    assert payload["sub"] == "1234"
    assert payload["role"] == "user"
    assert sig != ""
    print("PASS  test_decode_token")


def test_alg_none_variants():
    token = _make_hs256({"sub": "test"}, "secret")
    variants = generate_alg_none_tokens(token)
    assert len(variants) > 0
    for v in variants:
        assert v["alg"].lower() == "none"
        parts = v["token"].split('.')
        assert len(parts) in (2, 3)
        h = json.loads(b64url_decode(parts[0]))
        assert h["alg"].lower() == "none"
        assert b64url_decode(parts[1]) == b64url_decode(token.split('.')[1])
    print("PASS  test_alg_none_variants")


def test_forge_preserves_and_overrides():
    token = _make_hs256({"role": "user", "sub": "123", "iat": 1000}, "mysecret")
    forged = forge_token(token, {"role": "admin"}, secret="mysecret")

    _, payload, _ = decode_token(forged)
    assert payload["role"] == "admin"
    assert payload["sub"] == "123"       # preserved
    assert payload["iat"] == 1000        # preserved

    assert _verify_hs256(forged, "mysecret"), "Forged token failed signature check"
    print("PASS  test_forge_preserves_and_overrides")


def test_forge_alg_none_produces_unsigned():
    token = _make_hs256({"sub": "1"}, "secret")
    forged = forge_token(token, {"sub": "9999"}, alg="none")
    assert forged.endswith("."), "alg:none token should end with trailing dot"
    _, payload, sig = decode_token(forged)
    assert payload["sub"] == "9999"
    assert sig == ""
    print("PASS  test_forge_alg_none_produces_unsigned")


def test_bruteforce_finds_secret():
    secret = "sunshine"
    token = _make_hs256({"sub": "1"}, secret)
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as wl:
        wl.write("password\n123456\nsunshine\nadmin\n")
        wl_path = wl.name
    try:
        found = bruteforce_hs256(token, wl_path)
        assert found == secret, f"Expected {secret!r}, got {found!r}"
    finally:
        os.unlink(wl_path)
    print("PASS  test_bruteforce_finds_secret")


def test_bruteforce_returns_none_on_miss():
    token = _make_hs256({"sub": "1"}, "very-long-unguessable-secret-xyz")
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as wl:
        wl.write("password\n123456\nadmin\n")
        wl_path = wl.name
    try:
        result = bruteforce_hs256(token, wl_path)
        assert result is None
    finally:
        os.unlink(wl_path)
    print("PASS  test_bruteforce_returns_none_on_miss")


def test_scan_flags_missing_exp():
    token = _make_hs256({"sub": "1"}, "s")
    findings = scan(token)
    assert any("exp" in f["title"].lower() for f in findings), \
        f"Expected 'exp' finding, got: {[f['title'] for f in findings]}"
    print("PASS  test_scan_flags_missing_exp")


def test_scan_flags_expired():
    token = _make_hs256({"sub": "1", "exp": int(time.time()) - 3600}, "s")
    findings = scan(token)
    assert any("expired" in f["title"].lower() for f in findings), \
        f"Expected expired finding, got: {[f['title'] for f in findings]}"
    print("PASS  test_scan_flags_expired")


def test_scan_flags_kid_header():
    token = _make_hs256({"sub": "1"}, "s", header_extra={"kid": "key-1"})
    findings = scan(token)
    assert any("kid" in f["title"].lower() for f in findings), \
        f"Expected kid finding, got: {[f['title'] for f in findings]}"
    print("PASS  test_scan_flags_kid_header")


def test_kid_inject_generates_payloads():
    token = _make_hs256({"sub": "1", "role": "user"}, "secret")
    payloads = generate_kid_payloads(token)
    assert len(payloads) > 0

    # Pre-signed payloads should have a valid token field
    signed = [p for p in payloads if p["secret"] is not None and p["token"]]
    assert signed, "Expected at least one pre-signed kid payload"

    # Each pre-signed payload should verify with its stated secret
    for p in signed:
        token_str = p["token"]
        parts = token_str.split('.')
        assert len(parts) == 3, f"Expected 3-part token, got {len(parts)}"
        assert _verify_hs256(token_str, p["secret"]), \
            f"kid payload {p['name']!r} failed signature verification"

    print("PASS  test_kid_inject_generates_payloads")


# ── runner ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    tests = [
        test_decode_token,
        test_alg_none_variants,
        test_forge_preserves_and_overrides,
        test_forge_alg_none_produces_unsigned,
        test_bruteforce_finds_secret,
        test_bruteforce_returns_none_on_miss,
        test_scan_flags_missing_exp,
        test_scan_flags_expired,
        test_scan_flags_kid_header,
        test_kid_inject_generates_payloads,
    ]
    failed = 0
    for t in tests:
        try:
            t()
        except Exception as exc:
            print(f"FAIL  {t.__name__}: {exc}")
            failed += 1

    print()
    if failed:
        print(f"{failed}/{len(tests)} tests FAILED")
        sys.exit(1)
    else:
        print(f"All {len(tests)} tests passed.")
