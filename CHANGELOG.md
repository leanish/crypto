# Changelog

All notable changes to this project are documented in this file.

## Unreleased

### Added
- `crypto-core`: encryption of text and bytes with AES-256-GCM under a keyset whose keys take over on a schedule, identifiers
  with HMAC-SHA-256, and SHA-256 digests.
- `crypto-secret-service`: the same with a keyset kept in secret-service, read again as it changes.
