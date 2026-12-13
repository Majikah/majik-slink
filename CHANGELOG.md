# Changelog

All notable changes to Majik SLink are documented here.

## Unreleased

### Signature V2 migration

- Upgrade `@majikah/majik-signature` to 2.2.0 and `@majikah/majik-key` to 1.4.0, aligning SLink with the algorithm-tagged Signature V2 record and Majik Key identifier registries.
- Write new SLink signatures as immutable `MajikSignatureRecordV2` records and detached MJKSIG V2 CBOR envelopes.
- Normalize legacy V1 signature JSON and V1 MJKSIG artifacts into V2 runtime records without re-signing their historical payloads.
- Make SLink signature verification and `markVerified()` asynchronous; accept `ExpectedSignerV2` and the legacy MUID V1 public-key descriptor.
- Preserve SLink record version 2, bundle wrapper version 1, and the `majik-slink-v1:` canonical URL payload.

### Crypto-agile signing profiles

- Export a fixed `DEFAULT_SLINK_SIGNATURE_ALGORITHMS` profile for Ed25519 + ML-DSA-87 and allow callers to select exact namespaced signature KeyIds through `MajikSLink.create()`.
- Delegate algorithm validation to Majik Signature's handler registry and fail closed for unknown, duplicate, non-signature, reserved, unsupported, unimplemented, or unavailable algorithms.
- Validate that the unlocked MajikKey contains every selected signing key before signing; expose `algorithms` and `signerId` from the nested Signature V2 record.
- Add exact-set `requiredAlgorithms` verification policy and coverage for stable ML-DSA/SLH-DSA and explicitly selected experimental Falcon profiles.
- Preserve SLink record, bundle, and canonical URL version contracts.

### Serialization and security hardening

- Increase SLink JSON and detached MJKSIG ingress ceilings to 1 MiB so the complete set of currently registered signature profiles fits, while remaining bounded below Majik Signature's 16 MiB parser ceiling.
- Reject detached envelopes containing unrelated policy, seal, chain-anchor, or file-version metadata; SLink artifacts now accept only the single-signature envelope shape SLink itself persists.
- Add regression coverage for same-size algorithm-ID substitution, invalid/duplicate algorithm IDs, mismatched public keys, malformed CBOR top-level data, profile-aware size budgets, and full JSON/Base64/detached-CBOR round-trips.
- Preserve the existing SLink record, bundle, and canonical URL versions and retain strict over-limit rejection.

## 1.0.0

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

