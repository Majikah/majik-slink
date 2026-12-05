# Changelog

All notable changes to Majik SLink are documented here.

## [Unreleased]

### Developer experience

- Add a dedicated `@majikah/majik-slink/utils` package subpath for URL conversion, normalization, query filtering, eligibility checks, and complete URL metadata parsing.
- Accept WHATWG `URL` instances alongside strings in `MajikSLink.create()`, `generateChallenge()`, and `isSameResource()`; copy and normalize inputs without mutating caller-owned URL objects.

### Security and serialization

- Make the internal constructor runtime-gated so JavaScript callers cannot bypass validated factories.
- Verify the full-record SHA-256 hash and verification code alongside the embedded signature.
- Prevent creation of already-verified records and reject impossible reference/verified state combinations.
- Reject URLs containing embedded username/password credentials.
- Add a signed query-parameter policy with `all` (default), `allowlist`, `exclude`, and `none` modes; persist it in full and compact records.
- Bind the resolved query policy and selected decoded query entries into the existing `majik-slink-v1:` canonical payload.
- Retain scheme, port, and fragment as explicitly unsigned URL components.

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

