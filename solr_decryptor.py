#!/usr/bin/env python3
# Decrypt an Apache Solr DIH password (OpenSSL "Salted__" AES-128-CBC, MD5 KDF).
import sys, base64, hashlib

def evp_bytes_to_key(passphrase: bytes, salt: bytes, key_len=16, iv_len=16):
    # OpenSSL EVP_BytesToKey with MD5, 1 iteration (the legacy default Solr expects)
    d = b""; prev = b""
    while len(d) < key_len + iv_len:
        prev = hashlib.md5(prev + passphrase + salt).digest()
        d += prev
    return d[:key_len], d[key_len:key_len+iv_len]

def decrypt(enc_b64: str, passphrase: bytes) -> str:
    raw = base64.b64decode(enc_b64.strip())
    assert raw[:8] == b"Salted__", "Not an OpenSSL salted blob"
    salt, ct = raw[8:16], raw[16:]
    key, iv = evp_bytes_to_key(passphrase, salt)
    # AES-128-CBC decrypt (pure-Python via cryptography if present, else openssl-free fallback)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        pt = dec.update(ct) + dec.finalize()
    except ImportError:
        sys.exit("pip install cryptography  (or use the openssl one-liner)")
    pad = pt[-1]
    return pt[:-pad].decode("utf-8", "replace")

if __name__ == "__main__":
    enc = sys.argv[1]
    keyfile = sys.argv[2]
    # The key file content IS the passphrase. Try as-is and stripped (newline gotcha).
    data = open(keyfile, "rb").read()
    for label, p in [("as-is", data), ("stripped", data.rstrip(b"\r\n"))]:
        try:
            print(f"[{label}] -> {decrypt(enc, p)}")
        except Exception as e:
            print(f"[{label}] failed: {e}")
