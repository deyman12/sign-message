"""BIP322 generic signed messages.

Legacy message signing only ever worked for P2PKH.
BIP322 proves ownership of any address type by signing a
virtual transaction pair: to_spend creates a fake output
to the address, funded by a null input whose scriptSig
commits to the tagged message hash; to_sign spends that
output back to an OP_RETURN, and its witness is the
proof. Verification rebuilds both transactions and runs
the normal script/signature checks - here, the P2WPKH
case with a BIP143 sighash, which covers SegWit
addresses the legacy scheme cannot.
"""
import hashlib
import struct

from sign_message.crypto_shim import N, hash160, point_mul, pubkey_bytes

from sign_message.der_encoding import (
    der_decode_strict, der_encode, ecdsa_sign,
    ecdsa_verify)


def _tagged_hash(tag: str, message: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(
        tag_hash + tag_hash + message).digest()


def _varint(value: int) -> bytes:
    if value < 0xFD:
        return bytes([value])
    return b"\xfd" + struct.pack("<H", value)


def _push(data: bytes) -> bytes:
    if len(data) < 0x4C:
        return bytes([len(data)]) + data
    return b"\x4c" + bytes([len(data)]) + data


def p2wpkh_script(secret: int) -> bytes:
    return b"\x00\x14" + hash160(pubkey_bytes(secret))


def to_spend(message: bytes, script_pubkey: bytes) -> bytes:
    message_hash = _tagged_hash(
        "BIP0322-signed-message", message)
    script_sig = b"\x00" + _push(message_hash)
    tx = struct.pack("<i", 0)
    tx += b"\x01"                      # one input
    tx += b"\x00" * 32                 # null prev txid
    tx += struct.pack("<I", 0xFFFFFFFF)
    tx += _varint(len(script_sig)) + script_sig
    tx += struct.pack("<I", 0)         # sequence
    tx += b"\x01"                      # one output
    tx += struct.pack("<q", 0)         # value
    tx += _varint(len(script_pubkey)) + script_pubkey
    tx += struct.pack("<I", 0)         # locktime
    return tx


def _double_sha(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def bip143_sighash(prev_txid: bytes, script_code: bytes,
                   amount: int) -> bytes:
    """SIGHASH_ALL for the single-input to_sign tx:
    spends prev_txid:0 to an OP_RETURN output."""
    hash_prevouts = _double_sha(
        prev_txid + struct.pack("<I", 0))
    hash_sequence = _double_sha(struct.pack("<I", 0))
    output = struct.pack("<q", 0) + b"\x01\x6a"
    hash_outputs = _double_sha(output)
    preimage = struct.pack("<i", 0)            # version
    preimage += hash_prevouts
    preimage += hash_sequence
    preimage += prev_txid + struct.pack("<I", 0)
    preimage += _varint(len(script_code)) + script_code
    preimage += struct.pack("<q", amount)
    preimage += struct.pack("<I", 0)           # sequence
    preimage += hash_outputs
    preimage += struct.pack("<I", 0)           # locktime
    preimage += struct.pack("<I", 1)           # SIGHASH_ALL
    return _double_sha(preimage)


def sign_message(secret: int, message: bytes,
                 k: int = 0xB1322) -> dict:
    script_pubkey = p2wpkh_script(secret)
    spend_tx = to_spend(message, script_pubkey)
    prev_txid = _double_sha(spend_tx)
    program = script_pubkey[2:]
    script_code = b"\x76\xa9\x14" + program + b"\x88\xac"
    sighash = bip143_sighash(prev_txid, script_code, 0)
    r, s = ecdsa_sign(secret, sighash, k)
    s = min(s, N - s)
    return {
        "signature_der": der_encode(r, s) + b"\x01",
        "pubkey": pubkey_bytes(secret),
        "script_pubkey": script_pubkey,
    }


def verify_message(message: bytes, script_pubkey: bytes,
                   signature_der: bytes,
                   pubkey: bytes) -> bool:
    if script_pubkey[:2] != b"\x00\x14":
        return False
    if hash160(pubkey) != script_pubkey[2:]:
        return False
    if signature_der[-1] != 0x01:
        return False
    decoded = der_decode_strict(signature_der[:-1])
    if decoded is None:
        return False
    r, s = decoded
    if s > N // 2:
        return False
    spend_tx = to_spend(message, script_pubkey)
    prev_txid = _double_sha(spend_tx)
    script_code = b"\x76\xa9\x14" + script_pubkey[2:] \
        + b"\x88\xac"
    sighash = bip143_sighash(prev_txid, script_code, 0)
    # recover point from compressed pubkey
    x = int.from_bytes(pubkey[1:], "big")
    from sign_message.crypto_shim import P
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y & 1) != (pubkey[0] & 1):
        y = P - y
    return ecdsa_verify((x, y), sighash, r, s)


def bip322_demo() -> dict:
    secret = 1
    proof = sign_message(secret, b"proof of ownership")
    verifies = verify_message(
        b"proof of ownership", proof["script_pubkey"],
        proof["signature_der"], proof["pubkey"])
    wrong_message = verify_message(
        b"proof of ownership!", proof["script_pubkey"],
        proof["signature_der"], proof["pubkey"])
    # someone else's pubkey against key 1's script
    other = sign_message(2, b"proof of ownership")
    wrong_key = verify_message(
        b"proof of ownership", proof["script_pubkey"],
        other["signature_der"], other["pubkey"])
    return {
        "address_script": proof["script_pubkey"].hex(),
        "proof_verifies": verifies,
        "wrong_message_rejected": not wrong_message,
        "wrong_key_rejected": not wrong_key,
    }
