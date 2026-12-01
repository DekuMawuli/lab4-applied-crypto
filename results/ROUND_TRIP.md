# Round-trip evidence — real server (18.225.10.8:8080, user mdeku)

Run 2026-11-28. `sample.txt` is the evidence file; its companion files (`.enc`,
`.key`, `.hmac`, `.hmackey`) are generated locally and are gitignored, since
the keys must never be committed.

## Lab 3 regression (unchanged tab)

- `get_key` → 32-byte key.
- Local `encrypt_file` → `sample.txt.enc` (67 bytes = 39-byte plaintext + 28-byte overhead).
- Server `decrypt` reply, written to `sample.txt.dec`.
- **Result: `sample.txt.dec` is byte-for-byte identical to `sample.txt`.**
- `get_key` → 32-byte key, local `custom_hmac` → `sample.txt.hmac`.
- Server `verify_hmac` on the unmodified file → **`VERIFIED`**.
- Same key and HMAC, file with its last byte flipped (`sample_tampered_demo.txt`) → **`FAILED`**
  (not an `error` — confirms the two outcomes are distinguished correctly, per spec section 4.3).

Confirms the Lab 3 tab still works exactly as it did in the lab3 submission after
being wrapped into the new two-tab UI.

## Lab 4: certificate fetch + verify + El Gamal key transport

Two real round trips against the server, one per recipient, each:
`get_certificate` → `cert.verify_certificate` → `crypto_ops.generate_aes_key_b64`
→ `elgamal.encode_b64_string`.

| Recipient | Certificate verified | Public key | Output file | Format |
|---|---|---|---|---|
| `mperkin2` | Yes | `1034503561` (matches spec section 13.5's published test vector) | `mperkin2_mdeku_AES_enc_key.txt` | 11 lines, 154 bytes, CRLF-terminated |
| `oobed` | Yes | `3312833251` | `oobed_mdeku_AES_enc_key.txt` | 11 lines, 154 bytes, CRLF-terminated |

Both output files were uploaded to the shared `CryptoFall2026` Google Drive folder
following the `<recipient>_<sender>_<description>` naming convention, and the
plaintext AES key for each was sent out-of-band (email/message) to the
recipient for independent confirmation after they decrypt it with their own
private key. The encrypted files themselves are not committed to this
repository (gitignored, regenerated per run — same policy as lab3's `.enc`
files) since they're one-off artifacts for the Drive exchange, not source.

**Exception, by the instructor's explicit request:** `mperkin2_mdeku_unencrypted_AES_key.txt`
*is* committed to this repository (not gitignored) — it holds the plaintext
of the AES key that was El Gamal-encrypted and uploaded as
`mperkin2_mdeku_AES_enc_key.txt`. This is the verification mechanism Perk
asked for: he decrypts the Drive file with his private key, and Ramsey
checks that his decryption matches this submitted plaintext. This is a
narrow, explicitly-requested exception to the "AES keys are never committed"
rule, scoped to this one key, for this one verification purpose — the private
El Gamal key (`keypair.txt`) and every other generated key/HMAC material
remain gitignored as before.

### Confirmed both directions, with a real classmate

- **mdeku → oobed**: Obed confirmed by email that decrypting
  `oobed_mdeku_AES_enc_key.txt` with his private key reproduced the exact AES
  key generated above.
- **oobed → mdeku**: Obed uploaded `mdeku_oobed_AES_enc_key.txt` (his own
  generated AES key, El Gamal-encrypted with *my* verified public key — 11
  lines, 154 bytes, same format) and `mdeku_oobed_testnote2.txt.enc` (a short
  note, AES-256-GCM-encrypted with that key). I downloaded both and ran them
  through the actual UI (not a one-off script): the Lab 4 tab's `Decrypt
  Received Key` button recovered the AES key with `elgamal.decode_b64_lines`
  and my private key (loaded from `keypair.txt` via the new `keypair.py`
  module), then `Decrypt File with AES Key` decrypted the note locally with
  `crypto_ops.decrypt_local`: **plaintext recovered: `"Hi Mawuli"`.**

This is the strongest evidence in this submission: two independently built
clients, following only the shared spec and each other's certificates,
produced a working encrypted channel without either side needing to trust
anything but the CA's signature.

## Screenshots

`results/screenshots/_capture_demo.py` drives the real two-tab UI against the
real server (Lab 3: Get Key → Encrypt → Decrypt; Lab 4: Get Certificate for
`oobed` → Generate AES Key → Encrypt Key for Recipient → Encrypt File with AES
Key → Decrypt Received Key → Decrypt File with AES Key, the last two run
against the real files `oobed` sent back) and screenshots the actual window at
each step — see the README for the captured images.

## Automated test suite

`.venv/bin/python -m pytest crypto_client/ --ignore=crypto_client/tests/test_ui_common.py`
→ **50 passed**, covering the spec's section 9 framing/AES-GCM/HMAC vectors,
certificate parsing/verification (including the section 13.5 test vector and
tamper/substitution/parameter-mismatch rejections), the chunked El Gamal
encode/decode round trip, the private-key loader, and the tabbed UI
(including the file encrypt/decrypt actions). `test_ui_common.py` passes in
isolation (1 passed) but can't run in the same pytest process as `test_ui.py`
in this sandboxed environment — see the implementation ledger for why; it's a
tkinter/display limitation, not a code issue.
