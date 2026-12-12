"""Sign Message CLI: BIP322 for P2WPKH addresses.

sign:   WIF (hidden input) + message -> signature
verify: address + message + signature -> valid/invalid
"""
import argparse
import base64
import getpass
import secrets
import sys

from sign_message._secp import N, hash160, pubkey_bytes
from sign_message.bip322 import (p2wpkh_script,
                                 sign_message,
                                 verify_message)
from sign_message.segwit import (CHARSET, _convertbits,
                                 _hrp_expand, _polymod,
                                 bech32_encode)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZ" \
      "abcdefghijkmnopqrstuvwxyz"


def wif_to_secret(wif: str) -> int:
    value = 0
    for char in wif:
        value = value * 58 + B58.index(char)
    raw = value.to_bytes((value.bit_length() + 7) // 8,
                         "big")
    payload = raw[:-4]
    if payload[0] != 0x80:
        raise ValueError("not a mainnet WIF")
    key = payload[1:-1] if len(payload) == 34 else payload[1:]
    return int.from_bytes(key, "big")


def address_of(secret: int) -> str:
    program = hash160(pubkey_bytes(secret))
    return bech32_encode("bc", [0] + _convertbits(
        program, 8, 5))


def script_of(address: str) -> bytes:
    pos = address.rfind("1")
    hrp, body = address[:pos], address[pos + 1:]
    values = [CHARSET.index(c) for c in body]
    if _polymod(_hrp_expand(hrp) + values) != 1:
        raise ValueError("address checksum mismatch")
    data = values[:-6]
    if data[0] != 0:
        raise ValueError("only P2WPKH (v0) supported")
    program = bytes(_convertbits(data[1:], 5, 8,
                                 pad=False))
    if len(program) != 20:
        raise ValueError("only P2WPKH supported")
    return b"\x00\x14" + program


def main(argv=None):
    parser = argparse.ArgumentParser(prog="sign-message")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("message")
    v = sub.add_parser("verify")
    v.add_argument("address")
    v.add_argument("message")
    v.add_argument("signature",
                   help="base64 signature from sign")
    args = parser.parse_args(argv)
    if args.cmd == "sign":
        wif = getpass.getpass("WIF (hidden): ")
        try:
            secret = wif_to_secret(wif.strip())
        except (ValueError, IndexError):
            print("invalid WIF", file=sys.stderr)
            return 1
        nonce = secrets.randbelow(N - 1) + 1
        result = sign_message(secret,
                              args.message.encode(),
                              k=nonce)
        blob = result["pubkey"] + result["signature_der"]
        print(f"address:   {address_of(secret)}")
        print(f"signature: "
              f"{base64.b64encode(blob).decode()}")
        return 0
    try:
        script = script_of(args.address)
        blob = base64.b64decode(args.signature)
        pubkey, der = blob[:33], blob[33:]
    except Exception as exc:
        print(f"bad input: {exc}", file=sys.stderr)
        return 1
    ok = verify_message(args.message.encode(), script,
                        der, pubkey)
    print("valid" if ok else "INVALID")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
