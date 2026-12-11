# Security model

Klick protects **confidentiality**, **authenticity** and **integrity** of
transfers on an untrusted local network. Everything is automatic; users never
handle certificates.

## Identity
On first start every device generates an ECDSA P-256 key pair and a
self-signed certificate (stored in the user config directory). The **device ID is the SHA-256 fingerprint of the certificate**, so an
ID cannot be claimed without the private key.

### Key protection at rest
The private key file is encrypted with AES-256-GCM (`identity-key.enc`). The
random 256-bit wrapping key lives in the **OS keychain** (Windows Credential
Manager; Linux Secret Service, i.e. GNOME Keyring / KWallet), so a copied
config directory, backup or disk image is useless on its own. The ciphertext
is bound to the certificate (AEAD associated data) and tampering is detected.

If no keychain exists, Klick **asks the user** (quit, or store the key as a
`0600` plain file). Nothing is written before the user decides, and file
transfers are encrypted either way. An unprotected key is migrated to the
keychain automatically once one becomes available. If the keychain loses the
key, the identity is unrecoverable and must be reset (new device ID).

Limit: malware running as the same user can usually query the keychain too;
the protection targets backups, disk images and other users.

## Channel (confidentiality + integrity)
All transfers use **HTTPS with mutual TLS 1.3 only** (AEAD ciphers, forward
secrecy). There is no plaintext fallback. Each file additionally carries a
SHA-256 checksum (HTTP trailer) that the receiver verifies before the file
appears under its final name; partial files use a `.klickpart` suffix.

## Authenticity
* Discovery broadcasts are unauthenticated hints (address, port, fingerprint).
* The sender **pins** the fingerprint it learned from discovery; the TLS
  handshake fails if the peer cannot prove possession of that key.
* The receiver learns the sender's fingerprint from the client certificate.
* Names are self-asserted and displayed sanitized. An attacker can imitate a
  *name*, but not a *fingerprint*.
* **Short Authentication String (SAS):** both screens show a 40-bit code
  derived from the TLS session (RFC 5705 exporter). A man-in-the-middle
  terminating two separate sessions cannot make the codes match. Compare it
  whenever a device is unfamiliar.
* Upload tokens are random (256 bit) **and bound to the authenticated peer**.

## Availability / hardening
Path traversal is rejected, names are made Windows-safe, existing files are
never overwritten, symlinks are not followed inside sent folders, request body
and file counts are limited, only one pending request per peer, stalled
uploads time out, sessions expire.

## Known limitations (roadmap)
* No persistent trust store yet (trust-on-first-use with change warnings).
* Metadata (names, sizes) is visible to the peer *before* acceptance by design.
* A hostile device on the LAN can always flood UDP or open TCP connections.

Report vulnerabilities privately via GitHub Security Advisories.
