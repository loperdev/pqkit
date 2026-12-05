# Project Wycheproof vectors

Test vectors built from known attacks and edge cases, from
https://github.com/C2SP/wycheproof, folder `testvectors_v1`, commit
c0cfeee0654850a5f407628a00381e6e685227cd (29 November 2026). The files are
unmodified. They are licensed under the Apache License 2.0; see `LICENSE` in this
folder.

Seventeen files, 3,888 cases, covering every primitive pqkit is built from:
ChaCha20-Poly1305, HKDF, X25519, P-384 key exchange, Ed25519, Ed448, ML-KEM and
ML-DSA. They are used for testing only and are not part of the published package.
