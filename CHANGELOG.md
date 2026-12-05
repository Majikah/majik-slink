# Changelog

All notable changes to Majik SLink are documented here.

## [Unreleased]

### Security and serialization

- Enforce exact full-record, compact-record, and bundle wrapper schemas.
- Reject untrusted object graphs containing accessors, cycles, sparse arrays, symbols, exotic prototypes, prototype-related keys, non-finite numbers, excessive nesting, or oversized data.
- Bound URL, JSON, Base64, and detached MJKSIG input sizes before expensive parsing and cryptographic work.
- Require canonical Base64 and fatal UTF-8 decoding for the full-JSON transport format.
- Harden detached-artifact handling and validate compact metadata against the signed canonical URL.
- Return defensive signature and date copies and prevent arbitrary mutation of record fields.
- Add adversarial serialization, binary-parser, malformed-input, size-limit, and immutability regression tests.

### Persistence and release preparation

- Document the exact version-2 compact database record and detached MJKSIG bundle contract.
- Add a dedicated hostile-input test command and a release validation command.
- Retain the Node.js >=22.12.0 engine requirement and CI matrix on Node.js 22.12.0 and 24.
- Validate the published package contents with npm pack --dry-run in CI.

