"""DTLS 1.3 stateless cookie issuing and admission.

A first ClientHello without a cookie is answered with a HelloRetryRequest that
carries a cookie.  The cookie is a one byte version, a four byte issue time and
a thirty two byte MAC over the client address, the transport parameters and the
issue time.  The second ClientHello must echo the cookie and the transport
parameters it was bound to.
"""

from __future__ import annotations

import hashlib
import hmac

COOKIE_VERSION = 0x01
COOKIE_TTL = 60
LEGACY_VERSION = 0xFEFD
HRR_VERSION = 0xFEFC
COOKIE_EXT = 0x002C
PARAMS_EXT = 0x0039
COOKIE_LEN = 37
_ERROR = "invalid dtls cookie"


def _u16(value):
    number = int(value)
    if not 0 <= number <= 0xFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(2, "big")


def _u32(value):
    number = int(value)
    if not 0 <= number <= 0xFFFFFFFF:
        raise ValueError(_ERROR)
    return number.to_bytes(4, "big")


def _addr_bytes(address):
    if not isinstance(address, (tuple, list)) or len(address) != 2:
        raise ValueError(_ERROR)
    host, port = address
    if not isinstance(host, str) or not host:
        raise ValueError(_ERROR)
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 0xFFFF:
        raise ValueError(_ERROR)
    return host.encode("utf-8") + b":" + str(port).encode("ascii")


def _mac(secret, address, params, issued_at):
    material = (
        b"dtls13 cookie"
        + bytes([COOKIE_VERSION])
        + _addr_bytes(address)
        + b"|"
        + _u32(issued_at)
        + b"|"
        + hashlib.sha256(bytes(params)).digest()
    )
    return hmac.new(bytes(secret), material, hashlib.sha256).digest()


def cookie_ttl_ok(issued_at, now):
    """A cookie is fresh from its issue instant until the ttl elapses."""
    age = int(now) - int(issued_at)
    return 0 <= age <= COOKIE_TTL


def encode_cookie(secret, address, params, issued_at):
    """Serialise a cookie for one client address and parameter set."""
    body = bytes([COOKIE_VERSION]) + _u32(issued_at)
    return body + _mac(secret, address, params, issued_at)


def parse_cookie(blob):
    """Split a cookie into version, issue time and MAC."""
    data = bytes(blob)
    if len(data) != COOKIE_LEN:
        raise ValueError(_ERROR)
    if data[0] != COOKIE_VERSION:
        raise ValueError(_ERROR)
    return {
        "version": data[0],
        "issued_at": int.from_bytes(data[1:5], "big"),
        "mac": data[5:],
    }


def verify_cookie(secret, blob, address, params, now):
    """Return True only for a fresh cookie bound to this client and params."""
    try:
        cookie = parse_cookie(blob)
    except (ValueError, TypeError):
        return False
    if not cookie_ttl_ok(cookie["issued_at"], now):
        return False
    expected = _mac(secret, address, params, cookie["issued_at"])
    return hmac.compare_digest(expected, cookie["mac"])


def encode_client_hello(random, session_id, cookie, params):
    """Frame a ClientHello with an optional cookie and parameter extension."""
    if not isinstance(random, (bytes, bytearray)) or len(random) != 32:
        raise ValueError(_ERROR)
    if not isinstance(session_id, (bytes, bytearray)) or len(session_id) > 32:
        raise ValueError(_ERROR)
    extensions = b""
    if cookie is not None:
        body = _u16(len(cookie)) + bytes(cookie)
        extensions += _u16(COOKIE_EXT) + _u16(len(body)) + body
    if params is not None:
        extensions += _u16(PARAMS_EXT) + _u16(len(params)) + bytes(params)
    return (
        _u16(LEGACY_VERSION)
        + bytes(random)
        + bytes([len(session_id)])
        + bytes(session_id)
        + _u16(len(extensions))
        + extensions
    )


def parse_client_hello(raw):
    """Parse a ClientHello; duplicate extensions and slack are illegal."""
    data = bytes(raw)
    if len(data) < 35 + 2:
        raise ValueError(_ERROR)
    version = int.from_bytes(data[0:2], "big")
    if version != LEGACY_VERSION:
        raise ValueError(_ERROR)
    random = data[2:34]
    session_len = data[34]
    if session_len > 32:
        raise ValueError(_ERROR)
    pos = 35
    if pos + session_len > len(data):
        raise ValueError(_ERROR)
    session_id = data[pos : pos + session_len]
    pos += session_len
    if pos + 2 > len(data):
        raise ValueError(_ERROR)
    ext_len = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    if pos + ext_len != len(data):
        raise ValueError(_ERROR)
    end = pos + ext_len
    cookie = None
    params = None
    seen = set()
    while pos < end:
        if pos + 4 > end:
            raise ValueError(_ERROR)
        ext_type = int.from_bytes(data[pos : pos + 2], "big")
        body_len = int.from_bytes(data[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + body_len > end:
            raise ValueError(_ERROR)
        body = data[pos : pos + body_len]
        if ext_type in seen:
            raise ValueError(_ERROR)
        seen.add(ext_type)
        if ext_type == COOKIE_EXT:
            if len(body) < 2:
                raise ValueError(_ERROR)
            inner = int.from_bytes(body[0:2], "big")
            if 2 + inner != len(body):
                raise ValueError(_ERROR)
            cookie = body[2 : 2 + inner]
        elif ext_type == PARAMS_EXT:
            params = body
        pos += body_len
    return {
        "version": version,
        "random": random,
        "session_id": session_id,
        "cookie": cookie,
        "transport_params": params,
        "extensions": sorted(seen),
    }


def build_hrr(secret, raw, address, now):
    """Answer a cookieless ClientHello with a cookie carrying HRR."""
    hello = parse_client_hello(raw)
    if hello["cookie"] is not None:
        raise ValueError(_ERROR)
    params = hello["transport_params"] or b""
    cookie = encode_cookie(secret, address, params, now)
    return _u16(HRR_VERSION) + _u16(len(cookie)) + cookie


def admit_client(secret, raw, address, now, seen=None):
    """Parse, verify, deduplicate and admit one client hello."""
    cache = set() if seen is None else seen
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "peer": None,
        "cookie": None,
    }
    try:
        hello = parse_client_hello(raw)
    except (ValueError, TypeError):
        result["reason"] = "malformed"
        return result
    result["stage"] = "cookie"
    params = hello["transport_params"] or b""
    if hello["cookie"] is None:
        cookie = encode_cookie(secret, address, params, now)
        result["state"] = "retry"
        result["reason"] = "cookie_required"
        result["cookie"] = cookie
        return result
    if not verify_cookie(secret, hello["cookie"], address, params, now):
        result["reason"] = "cookie_invalid"
        return result
    result["stage"] = "replay"
    if hello["cookie"] in cache:
        result["reason"] = "replay"
        return result
    cache.add(hello["cookie"])
    result["state"] = "admitted"
    result["stage"] = "admit"
    result["peer"] = tuple(address)
    result["cookie"] = hello["cookie"]
    return result