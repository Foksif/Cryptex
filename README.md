# CryptexFS

<p align="center">
  <img src="cryptex.png" alt="CryptexFS" width="100%" />
</p>

![Platform](https://img.shields.io/badge/platform-Linux-222?style=flat-square&logo=linux)
![Language](https://img.shields.io/badge/C%2FC%2B%2B-blue?style=flat-square&logo=cplusplus)
![FUSE](https://img.shields.io/badge/FUSE-3-555?style=flat-square)
![Status](https://img.shields.io/badge/status-WIP-orange?style=flat-square)
![License](https://img.shields.io/github/license/Foksif/Cryptex?style=flat-square)

An experimental encrypted filesystem for Linux, built with FUSE.

File data is split into encrypted chunks, and metadata is kept in SQLite.

> ⚠️ Work in progress. Don't trust it with important data yet.

## Stack

| Purpose        | Tool              |
| -------------- | ----------------- |
| Filesystem     | FUSE3             |
| Encryption     | ChaCha20-Poly1305 |
| Key derivation | Argon2id          |
| Metadata       | SQLite            |

## License

MIT
