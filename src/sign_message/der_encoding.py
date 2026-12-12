"""ECDSA signature encodings: DER strictness, malleability,
and low-R grinding.

A signature (r, s) is not bytes until someone encodes it,
and encoding freedom is attack surface. Before BIP66,
OpenSSL accepted many DER variants of the same signature
- extra padding, negative-looking integers, trailing
garbage - so the same spend could carry different
signature bytes, changing the txid without changing
validity (transaction malleability). Separately, (r, s)
and (r, n - s) both verify; BIP146/low-S rules made the
high-S form non-standard, then invalid in SegWit
scripts. And because DER length depends on leading
zeros, signers grind the nonce until r has a short
encoding (low-R), saving a byte or two per input - a
fee optimization that must not weaken nonce generation.
"""
import hashlib

from sign_message.crypto_shim import N, point_mul


def der_encode(r: int, s: int) -> bytes:
    def integer(value: int) -> bytes:
        raw = value.to_bytes(
            (value.bit_length() + 7) // 8 or 1, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return b"\x02" + bytes([len(raw)]) + raw
    body = integer(r) + integer(s)
    return b"\x30" + bytes([len(body)]) + body


def der_decode_strict(data: bytes):
    """BIP66-style strict DER: exact lengths, minimal
    integer encoding, positive values, no trailing data.
    Returns (r, s) or None."""
    if len(data) < 8 or data[0] != 0x30:
        return None
    if data[1] != len(data) - 2:
        return None
    pos = 2
    values = []
    for _ in range(2):
        if pos + 2 > len(data) or data[pos] != 0x02:
            return None
        length = data[pos + 1]
        start = pos + 2
        if length == 0 or start + length > len(data):
            return None
        raw = data[start:start + length]
        if raw[0] & 0x80:
            return None  # negative
        if length > 1 and raw[0] == 0x00 \
                and not raw[1] & 0x80:
            return None  # unnecessary padding
        values.append(int.from_bytes(raw, "big"))
        pos = start + length
    if pos != len(data):
        return None
    r, s = values
    if not (1 <= r < N and 1 <= s < N):
        return None
    return r, s


def ecdsa_sign(secret: int, digest: bytes, k: int):
    z = int.from_bytes(digest, "big")
    r = point_mul(k)[0] % N
    s = (pow(k, -1, N) * (z + r * secret)) % N
    return r, s


def ecdsa_verify(pub, digest: bytes, r: int, s: int) -> bool:
    from sign_message.crypto_shim import point_add
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(digest, "big")
    w = pow(s, -1, N)
    point = point_add(point_mul(z * w % N),
                      point_mul(r * w % N, pub))
    return point is not None and point[0] % N == r


def grind_low_r(secret: int, digest: bytes,
                k_start: int, max_tries: int = 100000):
    """Retry nonces until r encodes in 32 bytes without
    the sign-padding byte (r < 2^255). Returns
    (r, s_low, tries)."""
    for tries in range(1, max_tries + 1):
        r, s = ecdsa_sign(secret, digest, k_start + tries)
        if r < 2 ** 255:
            return r, min(s, N - s), tries
    raise RuntimeError("no low-R nonce found")


def der_demo() -> dict:
    secret = 0xDE12
    pub = point_mul(secret)
    digest = hashlib.sha256(b"encoding matters").digest()
    # pick a nonce whose r needs no sign padding, so the
    # unnecessary-padding variant below is well-formed
    k = 424242
    r, s = ecdsa_sign(secret, digest, k)
    while r >= 2 ** 255:
        k += 1
        r, s = ecdsa_sign(secret, digest, k)
    s_low = min(s, N - s)
    encoded = der_encode(r, s_low)
    roundtrip = der_decode_strict(encoded) == (r, s_low)
    # malleated high-S twin also verifies mathematically
    twin_verifies = ecdsa_verify(pub, digest, r, N - s_low)
    # non-strict variants rejected
    trailing_rejected = der_decode_strict(
        encoded + b"\x00") is None
    # unnecessary leading zero inside r integer
    body_r = b"\x02\x21\x00" + r.to_bytes(32, "big") \
        if r < 2 ** 255 else None
    padded_rejected = None
    if body_r is not None:
        s_int = der_encode(r, s_low)
        # rebuild with padded r
        def integer(value):
            raw = value.to_bytes(
                (value.bit_length() + 7) // 8 or 1, "big")
            if raw[0] & 0x80:
                raw = b"\x00" + raw
            return b"\x02" + bytes([len(raw)]) + raw
        body = body_r + integer(s_low)
        padded_rejected = der_decode_strict(
            b"\x30" + bytes([len(body)]) + body) is None
    r2, s2, tries = grind_low_r(secret, digest, k_start=1000)
    return {
        "der_roundtrip": roundtrip,
        "der_length": len(encoded),
        "high_s_twin_verifies": twin_verifies,
        "trailing_garbage_rejected": trailing_rejected,
        "unnecessary_padding_rejected": padded_rejected,
        "low_r_found": r2 < 2 ** 255,
        "low_r_tries": tries,
        "low_r_der_length": len(der_encode(r2, s2)),
        "low_r_verifies": ecdsa_verify(pub, digest, r2, s2),
    }
