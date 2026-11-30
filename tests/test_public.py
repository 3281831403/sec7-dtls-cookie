"""Public smoke tests for DTLS 1.3 cookies."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from dtlscookie import (
    admit_client,
    build_hrr,
    cookie_ttl_ok,
    encode_client_hello,
    encode_cookie,
    parse_client_hello,
    parse_cookie,
    verify_cookie,
)

SECRET = b"cookie-secret"
ADDR = ("192.0.2.10", 4444)
OTHER = ("192.0.2.11", 4444)
PARAMS = b"\x00\x02\x0a\x0a"
RANDOM = bytes(range(32))
SID = b"\x01\x02\x03\x04"


def ref_cookie(secret, address, params, issued_at):
    host, port = address
    material = (
        b"dtls13 cookie"
        + bytes([1])
        + host.encode() + b":" + str(port).encode()
        + b"|"
        + issued_at.to_bytes(4, "big")
        + b"|"
        + hashlib.sha256(params).digest()
    )
    return bytes([1]) + issued_at.to_bytes(4, "big") + hmac.new(
        secret, material, hashlib.sha256
    ).digest()


def raw_hello(session_id=SID, extensions=(), version=0xFEFD, random=RANDOM):
    ext = b"".join(
        t.to_bytes(2, "big") + len(b).to_bytes(2, "big") + b for t, b in extensions
    )
    return (
        version.to_bytes(2, "big")
        + random
        + bytes([len(session_id)])
        + session_id
        + len(ext).to_bytes(2, "big")
        + ext
    )


def cookie_ext(cookie, declared=None):
    inner = len(cookie) if declared is None else declared
    return (0x002C, inner.to_bytes(2, "big") + cookie)


def test_cookie_layout_and_issue_time() -> None:
    cookie = encode_cookie(SECRET, ADDR, PARAMS, 1700000000)
    assert len(cookie) == 37
    assert cookie == ref_cookie(SECRET, ADDR, PARAMS, 1700000000)
    parsed = parse_cookie(cookie)
    assert parsed["version"] == 1
    assert parsed["issued_at"] == 1700000000
    assert parsed["mac"] == cookie[5:]
    with pytest.raises(ValueError):
        parse_cookie(cookie[:36])
    with pytest.raises(ValueError):
        parse_cookie(cookie + b"\x00")
    with pytest.raises(ValueError):
        parse_cookie(b"\x02" + cookie[1:])


def test_cookie_is_bound_to_address_and_parameters() -> None:
    cookie = encode_cookie(SECRET, ADDR, PARAMS, 1000)
    assert verify_cookie(SECRET, cookie, ADDR, PARAMS, 1000) is True
    assert verify_cookie(SECRET, cookie, OTHER, PARAMS, 1000) is False
    assert verify_cookie(SECRET, cookie, ADDR, PARAMS + b"\x01", 1000) is False
    assert verify_cookie(SECRET + b"x", cookie, ADDR, PARAMS, 1000) is False
    tampered = bytearray(cookie)
    tampered[20] ^= 0x01
    assert verify_cookie(SECRET, bytes(tampered), ADDR, PARAMS, 1000) is False


def test_cookie_freshness_window() -> None:
    assert cookie_ttl_ok(1000, 1000) is True
    assert cookie_ttl_ok(1000, 1060) is True
    assert cookie_ttl_ok(1000, 1061) is False
    assert cookie_ttl_ok(1000, 999) is False
    cookie = encode_cookie(SECRET, ADDR, PARAMS, 1000)
    assert verify_cookie(SECRET, cookie, ADDR, PARAMS, 1060) is True
    assert verify_cookie(SECRET, cookie, ADDR, PARAMS, 1061) is False
    assert verify_cookie(SECRET, cookie, ADDR, PARAMS, 999) is False


def test_client_hello_needs_one_exact_cookie_extension() -> None:
    cookie = encode_cookie(SECRET, ADDR, PARAMS, 1000)
    hello = encode_client_hello(RANDOM, SID, cookie, PARAMS)
    parsed = parse_client_hello(hello)
    assert parsed["version"] == 0xFEFD
    assert parsed["random"] == RANDOM
    assert parsed["session_id"] == SID
    assert parsed["cookie"] == cookie
    assert parsed["transport_params"] == PARAMS
    assert parse_client_hello(raw_hello())["cookie"] is None
    downgraded = bytearray(hello)
    downgraded[0:2] = b"\x03\x01"
    with pytest.raises(ValueError):
        parse_client_hello(bytes(downgraded))
    with pytest.raises(ValueError):
        parse_client_hello(raw_hello(extensions=[cookie_ext(cookie), cookie_ext(cookie)]))
    with pytest.raises(ValueError):
        parse_client_hello(
            raw_hello(extensions=[cookie_ext(cookie, declared=len(cookie) + 1)])
        )


def test_hrr_cookie_and_admission_pipeline() -> None:
    fresh = encode_client_hello(RANDOM, SID, None, PARAMS)
    hrr = build_hrr(SECRET, fresh, ADDR, 1000)
    assert hrr[0:2] == b"\xfe\xfc"
    assert int.from_bytes(hrr[2:4], "big") == 37
    cookie = hrr[4:]
    assert cookie == encode_cookie(SECRET, ADDR, PARAMS, 1000)
    seen = set()
    first = admit_client(SECRET, fresh, ADDR, 1000, seen)
    assert first["state"] == "retry"
    assert first["stage"] == "cookie"
    assert first["cookie"] == cookie
    second = encode_client_hello(RANDOM, SID, cookie, PARAMS)
    admitted = admit_client(SECRET, second, ADDR, 1000, seen)
    assert admitted["state"] == "admitted"
    assert admitted["stage"] == "admit"
    assert admitted["peer"] == ADDR
    replay = admit_client(SECRET, second, ADDR, 1000, seen)
    assert replay["state"] == "rejected"
    assert replay["reason"] == "replay"