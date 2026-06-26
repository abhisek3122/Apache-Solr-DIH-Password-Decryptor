# Apache Solr DIH Password Decryptor

Recover the plaintext database password from an **Apache Solr DataImportHandler (DIH)** `dataSource` configuration, given the encrypted `password` value and its `encryptKeyFile`.

Solr DIH lets you avoid storing a plaintext DB password in `data-config.xml` by encrypting it with OpenSSL and keeping the passphrase in a separate key file:

```xml
<dataSource driver="com.microsoft.sqlserver.jdbc.SQLServerDriver"
            url="jdbc:sqlserver://{hostname}:{port};databaseName={dbName}"
            user="{userName}"
            password="{base64 OpenSSL Salted__ blob, e.g. U2FsdGVkX1...}"
            encryptKeyFile="/path/to/key.txt"/>
```

If you have read access to **both** the config and the key file, the password is fully recoverable — the key file holds the passphrase, not a real secret boundary. This tool reverses the scheme.

## What it targets

This is specific to Solr DIH's encryption format:

- The `password` attribute is an OpenSSL `enc -aes-128-cbc -a -salt` blob. It is base64 and decodes to bytes beginning with `Salted__`.
- The `encryptKeyFile` contains the **passphrase**, not the AES key. The actual AES key and IV are derived at decryption time from the passphrase plus the salt embedded in the blob.

The same `Salted__` + MD5-KDF pattern appears in other tools too, but this is scoped to and tested against the Solr DIH format.

## Installation

```bash
pip install cryptography
```

## Usage

```bash
python3 solr_decryptor.py '<password-attr-value>' /path/to/encryptKeyFile
```

Example:

```bash
$ python3 solr_decryptor.py 'U2FsdGVkX1+bzVBWmKEYVw59cQfzSrDeEgDeIRrhlRU=' key.txt
[as-is]    -> S3cretDBpass!
[stripped] -> S3cretDBpass!
```

The tool prints two attempts — the passphrase exactly as the file contains it, and with a trailing newline stripped. Whichever line is readable text is your password (see gotcha #2 below for why this matters).

## How it works

```
base64 password blob
  -> raw bytes
  -> strip 8-byte "Salted__" header
  -> split: 8-byte salt + ciphertext
  -> MD5(passphrase + salt) x2  ->  16-byte AES key + 16-byte IV
  -> AES-128-CBC decrypt
  -> strip PKCS#7 padding
  -> plaintext password
```

The key/IV are never stored. They are regenerated from `passphrase + salt` every time using OpenSSL's `EVP_BytesToKey` (MD5, one iteration), which is why only those two inputs are needed.

## Gotchas

These two are the entire reason a dedicated tool is more reliable than a raw `openssl` command:

1. **MD5 key derivation is mandatory.** This format predates OpenSSL's switch (1.1.0+) to SHA-256 as the default KDF digest. Using the wrong digest derives a different key and the decrypt produces garbage with no error. The tool hardcodes MD5 to match Solr.

2. **Trailing newline in the key file.** If the key file was written with a trailing newline (e.g. `echo passphrase > key.txt`), that newline is part of the passphrase unless trimmed — and a one-byte difference changes every derived byte. The tool tries both the raw and newline-stripped passphrase so you don't have to guess.

## OpenSSL one-liner (alternative)

If you prefer the CLI and your OpenSSL version cooperates:

```bash
echo '<password-attr-value>' | openssl enc -aes-128-cbc -d -a -md md5 -k "$(cat /path/to/encryptKeyFile)"
```

Note the required `-md md5`. Using `$(cat ...)` strips a trailing newline from the key file, which handles gotcha #2 for the common case.

## A note on the scheme

Single-iteration MD5 key derivation over an OpenSSL `Salted__` blob is reversible obfuscation, not strong secret protection. Anyone with read access to the config and the key file recovers the credential. Treat recovered passwords accordingly.

## Responsible use

This tool is for authorized security assessments, recovery of your own credentials, and educational purposes only. Use it only against systems and data you own or have explicit written permission to test.