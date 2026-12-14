---
"@lifo-sh/core": patch
---

`node:crypto`: `KeyObject`, `createSecretKey`, `createPrivateKey`, `createPublicKey`, `sign`/`verify` and `createSign`/`createVerify` for RSA, EC (P-256, P-384, P-521) and Ed25519 keys, plus SHA-384, so libraries such as jose 5 sign and verify JWTs in a box. The synchronous forms are pure JS (and not constant-time). The callback forms of `sign`, `verify` and `pbkdf2` run on Web Crypto where it can do what Node does, so they no longer block the box. Encrypted keys, key generation, `KeyObject.from(CryptoKey)` and other key types throw an error that names what is missing.
