# Changelog

All notable changes to Majik SLink are documented here.

## 2.0.0 — 2026-12-13

### Signature V2 migration

- Upgrade `@majikah/majik-signature` to 2.2.0 and `@majikah/majik-key` to 1.4.0, aligning SLink with algorithm-tagged Signature V2 records and Majik Key identifier registries.
- Write new SLink signatures as immutable `MajikSignatureRecordV2` records and detached MJKSIG V2 CBOR envelopes.
- Normalize legacy V1 signature JSON and V1 MJKSIG artifacts into V2 runtime records without re-signing their historical payloads.
- Make `verify()`, `verifySignature()`, `markVerified()`, and bundle reconstruction asynchronous.
- Preserve SLink record version 2, bundle wrapper version 1, and the `majik-slink-v1:` canonical URL payload.

### Crypto-agile signing profiles

- Export a fixed `DEFAULT_SLINK_SIGNATURE_ALGORITHMS` profile for Ed25519 + ML-DSA-87 and allow callers to select exact namespaced signature KeyIds through `MajikSLink.create()`.
- Delegate algorithm validation to Majik Signature's handler registry and fail closed for unknown, duplicate, non-signature, reserved, unsupported, unimplemented, or unavailable algorithms.
- Validate that MajikKey contains every selected signing key before signing; expose `algorithms` and `signerId` from the nested Signature V2 record.
- Add exact-set `requiredAlgorithms` verification policy and coverage for stable ML-DSA/SLH-DSA and explicitly selected experimental Falcon profiles.
- Preserve SLink record, bundle, and canonical URL version contracts.

### Serialization and security hardening

- Set bounded 1 MiB JSON and detached MJKSIG ceilings with measured signature-profile headroom, remaining below Majik Signature's 16 MiB parser ceiling.
- Reject detached envelopes containing unrelated policy, seal, chain-anchor, or file-version metadata.
- Add regression coverage for algorithm/key substitution, malformed CBOR, profile-aware size budgets, and full JSON/Base64/detached-CBOR round-trips.
- Preserve the existing SLink record, bundle, and canonical URL versions.

### Final adversarial security hardening

- Bound decoded URL query entries and reject decoded control characters.
- Validate create/verify options and expected-signer objects through own data properties; reject getters, unexpected fields, and forged instances.
- Validate genuine MajikKey instances with the library's native private-brand accessors.
- Use native URL and binary accessors, defensive byte snapshots, and shared-memory rejection for detached artifacts.
- Reject polluted Object.prototype during ordinary JSON ingress.
- Downgrade persisted `verified` state when hydrating untrusted JSON or detached bundles; clear stale verification timestamps on non-verified transitions.
- Add deterministic seeded mutation tests and adversarial API-boundary tests without introducing a new fuzzing dependency.
- Clarify that outer `user_id` and `muid` fields are routing metadata, not proof of signer identity.

### Documentation and developer experience

- Consolidate the public API and persistence contract in `API_REFERENCE.md`; keep the README focused on installation and common workflows.
- Remove completed internal roadmap/checklist documents from the package repository.
- Improve API JSDoc and explicitly document the separation between signature verification, MUID identity authentication, and external URL-control challenges.
- Prepare package metadata and lockfile for the 2.0.0 major release; no npm publish or release tag is created by this change.
