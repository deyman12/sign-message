import base64
import sys
sys.path.insert(0, "src")
from sign_message.bip322 import (p2wpkh_script, sign_message,
                                 verify_message)
from sign_message.cli import address_of, script_of, \
    wif_to_secret

# key 1 compressed WIF
WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"


def test_sign_verify_round_trip():
    secret = wif_to_secret(WIF)
    assert secret == 1
    result = sign_message(secret, b"hello", k=12345)
    assert verify_message(b"hello",
                          result["script_pubkey"],
                          result["signature_der"],
                          result["pubkey"])
    assert not verify_message(b"tampered",
                              result["script_pubkey"],
                              result["signature_der"],
                              result["pubkey"])


def test_address_script_round_trip():
    address = address_of(1)
    assert address == \
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    assert script_of(address) == p2wpkh_script(1)


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
