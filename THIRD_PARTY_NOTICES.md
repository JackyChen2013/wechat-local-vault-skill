# Third-party notices

## wechat-decrypt

- Repository: https://github.com/freanocank/wechat-decrypt
- Pinned commit: `f0b3f9f95dda2d954ee3dbe1d139fb1944a5ecfd`
- Copyright (c) 2026 cocofeng
- License: MIT; full original license included in `vendor/LICENSE.wechat-decrypt`.

Files obtained directly from that commit:

| Local file | Original path | Changes |
| --- | --- | --- |
| `vendor/wal_snapshot.py` | `scripts/common/wal_snapshot.py` | None |
| `vendor/sqlcipher_decrypt.py` | `scripts/common/sqlcipher_decrypt.py` | Input file reads use context managers; no cryptographic changes |

`scripts/capture_hook.js` adapts `scripts/macos/hook_pbkdf.js` from the same commit. Changes: strict parameter matching, send only structured raw-key candidate events after successful derivation, remove all key/console logging and export enumeration. The original MIT copyright and permission apply to this adaptation too.

`vendor/manifest.json` records runtime SHA-256 values; patched vendored files also retain their upstream SHA-256 and patch description. No vendored standalone CLI is used by the Skill; use the private wrappers in `scripts/` so keys never appear as shell arguments.

## Excluded source

The earlier research project `mcncarl/yichen-skills`, pinned commit `ed6200f81ff1fddd1482ad6cae7f4a75de5ffc75`, has a Personal Learning and Non-Commercial Use License restricting redistribution. Its code, prompts and documentation are not included in this repository. Permission to use the MIT source above does not grant permission to redistribute that separate project or its additions.

## Runtime dependencies

`cryptography`, optional `frida`, and the Python < 3.14 `zstandard` fallback are installed separately by pip and are not vendored here. Their respective distributions retain their own licenses. The decryption dependency supplies AES, the optional capture dependency supplies the local process probe, and the fallback supplies bounded message decompression where the Python standard library does not provide it. No production API, account configuration or cloud credentials are bundled.

The conversation index, statistics, CLI and fictional fixtures are standalone code written for this package. They use general database layout and implementation ideas; no private business repository, data, customer materials or infrastructure configuration is distributed.
