# Changelog

All notable changes to this project are documented here. This project follows
[Semantic Versioning](https://semver.org). The SDK version and the format
version are independent: `__spec_version__` reports which format version a
build implements.

## [0.1.0] — 2026-08-30

First public release. Implements EIF Format Specification v1.0.

### Added
- Chunked container reader and writer with CRC-checked, typed chunks
- Capture Attestation Block with device, location, challenge and session binding
- Structural Integrity Layer: per-tile Merkle tree with RFC 6962 domain separation
- Cryptographic seal: ECDSA P-256 / SHA-256, fixed-width (r||s) signatures
- Hash-linked provenance chain with optional per-entry signatures
- Verification protocol L1–L5, with tamper localisation to tile coordinates
- Merkle inclusion proofs
- Command line tool: `keygen`, `capture`, `verify`, `inspect`, `append`,
  `extract`, `tamper-test`
- Canonical JSON serialisation for all signed structures

### Known limitations
- Image data is restricted to PNG; lossy payload profiles are not yet specified
- L5 device attestation requires a caller-supplied verifier; no platform
  attestation verifiers ship with this release
- No Android or iOS implementation
