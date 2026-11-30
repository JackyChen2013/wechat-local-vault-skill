# WeChat Local Vault Skill

This standalone, shareable Skill reads the owner's local WeChat 4.x database snapshots. It is not a login protocol, message sender, cloud relay or production CRM dependency.

## Structure and provenance

- `SKILL.md`: agent entry point; `README.md`: installation and human usage.
- `scripts/`: bounded capture, stable snapshot, authenticated decryption, local indexing, command-line query, statistics and private exports.
- `vendor/`: commit-pinned permissively licensed primitives; preserve license, upstream and local checksums, and patch notes in `THIRD_PARTY_NOTICES.md` and `vendor/manifest.json`.
- `tests/`: synthetic databases and mocked capture only. Never read a real WeChat container, key or customer record in automated tests.
- `references/`: capture setup and database schema limitations.
- `ROADMAP.md`: actual delivery and verification status.

## Boundaries

Do not copy code or documentation from the restricted yichen-skills package. Original permissive sources are identified in THIRD_PARTY_NOTICES.md. Only general technical designs may be referenced from private systems; no personal materials, cooperation/project information, account identifiers, contacts, messages, settings or runtime data belong in this repository or distribution history. Use fictional synthetic fixtures only. Audit distribution files and Git metadata before sharing. This project is a Skill and CLI package, without a website, server or model execution pipeline.

AI analysis is documentation-only: no model API, agent execution, auto-upload or AI-generated profile pipeline in the runtime. Deterministic statistics are local. Never infer the owner from a nickname; outgoing/incoming statistics require the user's explicit self identifier. Preserve unknown authors and unsupported schemas as visible coverage gaps.

Do not modify the official WeChat app, disable SIP, install system services, quit a user's client or capture keys during development/testing. End-user capture requires explicit authorization for a separately prepared app copy and a bounded operation. Keys and plaintext stay outside the checkout, in private owner-only paths; CLI output never includes keys or message bodies unless the user explicitly requests a query export.

## Validation

Run `python3 -m unittest discover -s tests -v` and the skill-creator `quick_validate.py` in an environment with requirements installed. Use only synthetic inputs. Test bad keys, WAL corruption, incomplete pages, changing snapshots, invalid paths, output collisions and capture failures. Do not claim real-client compatibility or live extraction was tested without evidence.

Use precise local commits. Public upload requires a confirmed target/visibility. Never publish runtime artifacts or private data.

For this shareable package, use the generic commit identity `Local Vault Contributors <noreply@users.noreply.github.com>` through per-command Git configuration, not global changes. Existing non-anonymous history must be remediated only after explicit authorization; do not force-push it implicitly.
