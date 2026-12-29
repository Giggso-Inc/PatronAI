"""raven_ed25519.py — Ed25519 signature check (RFC 8032), standard library only.

The auto-update updater uses this to check each release.json against the Giggso public keys
before anything is downloaded or unpacked (TDD-raven-auto-update.md: FR-14, BR-4, DEC-2).
It only verifies: there is no signing and no key generation here.

    verify(public_key, message, signature) -> bool

verify() never raises and is strict. It needs a 32-byte public key and a 64-byte signature. S
must be below the group order L, and the key and R must both be canonical encodings of points on
the curve. It checks the cofactorless equation [S]B == R + [k]A from RFC 8032 section 5.1.7, the
same check OpenSSL makes, so it agrees with the signing side.

The arithmetic is not constant-time. That is fine here because it only ever handles public data:
public keys, signed files and signatures.
"""
from __future__ import annotations

import hashlib

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int | None:
    """x for a given y and sign bit (RFC 8032 section 5.1.3), or None if there is none."""
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decode_point(encoded: bytes):
    """Extended coordinates (X, Y, Z, T) for a 32-byte encoding, or None if it is not a valid point."""
    if not isinstance(encoded, bytes) or len(encoded) != 32:
        return None
    y = int.from_bytes(encoded, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def _add(p, q):
    """Point addition in extended coordinates (RFC 8032 section 6)."""
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _multiply(scalar: int, point):
    result = _IDENTITY
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _same_point(p, q) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


_BASE = _decode_point((4 * pow(5, _P - 2, _P) % _P).to_bytes(32, "little"))


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only if `signature` is a valid Ed25519 signature of `message` by `public_key`."""
    try:
        if not (isinstance(public_key, bytes) and isinstance(message, bytes)
                and isinstance(signature, bytes)):
            return False
        if len(public_key) != 32 or len(signature) != 64:
            return False
        a = _decode_point(public_key)
        r_encoded = signature[:32]
        r = _decode_point(r_encoded)
        if a is None or r is None:
            return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(hashlib.sha512(r_encoded + public_key + message).digest(), "little") % _L
        return _same_point(_multiply(s, _BASE), _add(r, _multiply(k, a)))
    except Exception:  # noqa: BLE001 - never raise; a failed check is simply "not verified"
        return False
