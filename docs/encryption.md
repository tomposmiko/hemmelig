# Encryption

Hemmelig uses a **zero-knowledge architecture** where all encryption and decryption happens entirely in your browser. The server never sees your plaintext secrets or encryption keys.

## How It Works

1. **Secret Creation**: When you create a secret, it's encrypted in your browser before being sent to the server
2. **Key Transmission**: The decryption key is in the URL fragment of the link, for example `/s/<id>#<key>`. The browser never sends the fragment to the server
3. **Secret Retrieval**: When viewing a secret, the encrypted data is fetched and decrypted locally in your browser

## Why URL Fragments?

The decryption key is placed in the URL fragment (the part after `#`) for a critical security reason:

**URL fragments are never transmitted to servers.**

When you visit a URL like `https://example.com/s/abc123#xyz`:

- The browser sends a request to `https://example.com/s/abc123`
- The fragment (`#xyz`) stays in your browser
- Server logs, proxies, load balancers, and CDNs never see the fragment
- The key exists only in the browser's address bar and JavaScript

This is defined in [RFC 3986](https://datatracker.ietf.org/doc/html/rfc3986#section-3.5) and is a fundamental behavior of all web browsers.

Links in the older form `/secret/<id>#decryptionKey=<key>` still work.

### What This Means

| Component                     | Sees the Key? |
| ----------------------------- | ------------- |
| Your browser                  | ✅ Yes        |
| Hemmelig server               | ❌ No         |
| Reverse proxies (nginx, etc.) | ❌ No         |
| CDNs (Cloudflare, etc.)       | ❌ No         |
| Server access logs            | ❌ No         |
| Network monitoring tools      | ❌ No         |

**Note**: Be aware that browser history and bookmarks store the full URL including fragments.

## Technical Details

### Why This Encryption?

Hemmelig uses **AES-256-GCM** via the **Web Crypto API** for several important reasons:

- **Browser-native**: The Web Crypto API is built into all modern browsers. No external libraries required.
- **Hardware-accelerated**: AES is supported by dedicated instructions (AES-NI) in most modern CPUs (Intel, AMD, ARM), making encryption and decryption fast.
- **Battle-tested**: AES-256 is a NIST-approved standard.
- **Authenticated encryption**: GCM mode provides both confidentiality and integrity, detecting any tampering with the ciphertext.
- **No dependencies**: By using native browser APIs, we avoid supply chain risks from third-party cryptography libraries.

### Algorithm

- **Encryption**: AES-256-GCM (Galois/Counter Mode)
- **Key Derivation**: PBKDF2 with SHA-256
- **Implementation**: Web Crypto API (browser-native)

### Parameters

| Parameter         | Value              | Description                                              |
| ----------------- | ------------------ | -------------------------------------------------------- |
| Algorithm         | AES-GCM            | Authenticated encryption with associated data            |
| Key Length        | 256 bits           | Maximum AES key size                                     |
| IV Length         | 96 bits (12 bytes) | Initialization vector, randomly generated per encryption |
| Salt Length       | 32 characters      | Unique per secret, stored server-side                    |
| PBKDF2 Iterations | 1,300,000          | Key derivation iterations                                |
| PBKDF2 Hash       | SHA-256            | Hash function for key derivation                         |

### Encryption Process

1. **Key Generation**: A 32-character random key is generated using `nanoid`. With a password, the key string is `<random key>:<password>`
2. **Key Derivation**: PBKDF2 derives a 256-bit AES key from the key string and a unique salt
3. **Encryption**: AES-256-GCM encrypts the plaintext with a random 96-bit IV
4. **Output Format**: `IV (12 bytes) || Ciphertext`

## Password Protection

When you set a password on a secret:

- The random key from the link and the password are combined as `<random key>:<password>`, and PBKDF2 derives the encryption key from that string and the secret's unique salt
- The URL includes the `#<key>` fragment, and the recipient must also enter the password, so decryption needs both
- The client sends only a verifier, the SHA-256 digest of the derived key, to the server
- The server stores the verifier as `v3:<hex>` and compares it on retrieval without ever seeing the password or key
- Because the random key never reaches the server, the stored ciphertext, salt and verifier are not enough to guess the password offline
- Share the URL and the password through separate channels

### Older password-protected secrets

Secrets created before the combined scheme still decrypt; there is no migration:

- **v2** (verifier stored as `v2:<hex>`): the key was derived from the password alone, and the link has no `#<key>` fragment
- **Legacy** (Argon2 hash): created before verifier-based access; the raw password is sent for server-side comparison

`GET /api/secrets/:id/check` returns `passwordScheme` as `combined`, `derived` (v2) or `legacy`, and the salt for `combined` and `derived`. A cached frontend from before the combined scheme cannot open `combined` secrets; reloading the page fixes this.

### Decryption Process

1. **Parse**: Extract the 12-byte IV from the beginning of the encrypted data
2. **Key Derivation**: PBKDF2 derives the same AES key using the key string and salt
3. **Decryption**: AES-GCM decrypts and authenticates the ciphertext

Legacy password-protected secrets, created before verifier-based access, still require the raw password for server-side Argon2 comparison. New secrets never send the password or key to the server.

## Security Properties

- **Confidentiality**: AES-256 provides strong encryption
- **Integrity**: GCM mode provides authenticated encryption, detecting any tampering
- **Key Strength**: PBKDF2 with 1,300,000 iterations provides resistance against brute-force attacks
- **Forward Secrecy**: Each secret uses a unique salt and random IV

## File Encryption

Files are encrypted using the same AES-256-GCM scheme. The file buffer is encrypted directly, and the output format is identical: `IV || Ciphertext`.

File names are encrypted with the same key and salt before upload, so the server stores opaque values instead of the original names. Files uploaded by clients older than version 7 keep their plaintext names.

## What the Server Stores

- Encrypted secret (ciphertext)
- Salt (used for key derivation)
- Metadata (expiration, view count, etc.)

## What the Server Never Sees

- Plaintext secrets
- Encryption keys or passwords
- Decryption keys (passed via URL fragment)

## References

- [MDN Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) - Browser-native cryptography documentation
- [MDN AES-GCM](https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams) - AES-GCM algorithm parameters
- [MDN PBKDF2](https://developer.mozilla.org/en-US/docs/Web/API/Pbkdf2Params) - PBKDF2 key derivation parameters
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) - Best practices for cryptographic storage
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) - Key derivation recommendations
- [NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final) - Password-Based Key Derivation (current version)
- [NIST SP 800-132 Revision Proposal](https://csrc.nist.gov/News/2023/proposal-to-revise-nist-sp-800-132-pbkdf) - Upcoming revision with memory-hard functions
- [NIST AES Specification](https://csrc.nist.gov/publications/detail/fips/197/final) - Official AES standard (FIPS 197)
- [Crypto 101](https://www.crypto101.io/) - Free introductory course on cryptography
