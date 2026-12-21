# File Locker 🔒

Password-protect files (ID documents, certificates) **fully offline** in your browser.
No server, no external APIs, no CDN, no network requests, no tracking.

**Live:** https://nithin-redteam-security.github.io/file-locker/

## Features
- Lock / unlock single or multiple files, drag & drop
- Password strength meter + confirm password
- Tamil / English UI, mobile-friendly
- Original filename kept inside the encrypted data
- Original file is never deleted or modified

## Crypto
- AES-256-GCM (Web Crypto API only, no hand-rolled crypto)
- Key derived with PBKDF2-SHA-256, 600,000 iterations
- Random 16-byte salt and 12-byte IV for every file
- Wrong password or tampered file → clear error, nothing output
- Passwords and file contents are never stored or logged

## File format (`.flock`)
`FLKR1` magic (5) · salt (16) · IV (12) · AES-GCM ciphertext.
Plaintext: filename length (uint32 BE) · filename (UTF-8) · file bytes.

## ⚠️ Forgotten password = file lost forever
There is no recovery. Keep your original files safe.

## Test
`node test.mjs` — round-trip, wrong-password and tamper tests using the same format.

Built by Nithin Adith — https://nithin-redteam-security.github.io/
