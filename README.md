# Sign Message

Sign and verify Bitcoin messages with BIP322, for native SegWit (P2WPKH) addresses. Prove you control an address without moving funds.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/sign-message.git
```

## Usage

```bash
sign-message sign "I control this address"
sign-message verify bc1q... "I control this address" <signature>
```

## Notes

- Signing uses a fresh random nonce per signature; the WIF is read with hidden input and never stored.
- The signature blob is pubkey + DER signature, base64. It is this tool's interchange format, not the BIP322 witness serialization wallets exchange; verification here is exact, cross-wallet compatibility is not claimed.

## License

MIT
