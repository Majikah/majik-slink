# Majik SLink — Upgrade Checklist

This checklist is the execution tracker for MAJIK_SLINK_MASTERPLAN.md. Update it in each SLink upgrade PR.

## PR 1 — Majik Signature V2 migration

- [x] Upgrade @majikah/majik-signature to 2.2.0.
- [x] Upgrade @majikah/majik-key to 1.4.0.
- [x] Align direct @noble/hashes dependency with the current crypto package baseline.
- [x] Make V2 immutable signature records the SLink runtime model.
- [x] Write detached MJKSIG V2 CBOR envelopes.
- [x] Read and normalize legacy V1 signature JSON without re-signing.
- [x] Read legacy MJKSIG artifacts through the V2 envelope compatibility reader.
- [x] Preserve SLink record v2, bundle wrapper v1, and majik-slink-v1: canonical payload semantics.
- [x] Make verify(), verifySignature(), and markVerified() asynchronous.
- [x] Accept ExpectedSignerV2 verification descriptors.
- [x] Preserve compatibility with the legacy MUID Ed25519 + ML-DSA-87 public-key descriptor.
- [x] Update README, API reference, and changelog.
- [x] Add the master plan and forward checklist.
- [x] Add regression coverage for V1 JSON and detached-artifact migration.
- [x] Confirm CI, typecheck, tests, build, and npm pack checks pass.
- [x] Review PR diff and merge (PR #6 merged).

## PR 2 — Crypto-agile signing profiles

- [x] Export DEFAULT_SLINK_SIGNATURE_ALGORITHMS as the explicit Ed25519 + ML-DSA-87 profile.
- [x] Add algorithms?: readonly KeyId[] to SLink creation options.
- [x] Delegate algorithm resolution to Majik Signature's registry.
- [x] Reject unknown, duplicate, reserved, unsupported, unimplemented, KEM, key-agreement, and wallet IDs.
- [x] Validate that MajikKey contains every selected signing key before signing.
- [x] Ensure explicit profiles are used exactly as requested, without fallback or added algorithms.
- [x] Expose algorithms and signerId convenience getters from the nested V2 record.
- [x] Add exact-set required-algorithm verification policy.
- [x] Test stable ML-DSA/SLH-DSA and explicitly experimental Falcon profiles.
- [x] Keep the default hybrid profile stable and unchanged.
- [x] Confirm CI, typecheck, tests, build, and npm pack checks pass on Node.js 22.12.0 and 24.
- [x] Review PR diff and merge (PR #7 merged).

## PR 3 — Serialization and security hardening

- [x] Review JSON and MJKSIG size ceilings against permitted signature sizes; set 1 MiB SLink-specific bounds with measured registered-profile headroom.
- [x] Keep ceilings strict and reject oversized artifacts before expensive parsing; retain a ceiling well below Majik Signature's 16 MiB parser limit.
- [x] Add malformed signature-record and malformed CBOR tests, including multiple top-level CBOR items and invalid envelope shape.
- [x] Add algorithm/key-ID substitution and mismatched public-key tests, including equal-size algorithm substitutions.
- [x] Add missing-key, unknown, reserved, duplicate, KEM, and unsupported-algorithm tests.
- [x] Add requiredAlgorithms policy enforcement tests (exact-set match and mismatch remain covered).
- [x] Add full JSON, Base64, and detached bundle round-trips for default, ML-DSA, SLH-DSA, and experimental Falcon profiles.
- [x] Confirm verification code and canonical URL hashes remain independent of signing profile.
- [x] Reject detached SLink envelopes containing unrelated policy, seal, chain-anchor, or file-version metadata.
- [x] Review defensive-copy, mutation, accessors, prototypes, nesting, and size-limit behavior.
- [x] Confirm CI, typecheck, tests, build, and npm pack checks pass on Node.js 22.12.0 and 24.
- [x] Review PR diff and merge (PR #8 merged).

## PR 4 — Final adversarial security hardening

- [x] Bound URL query-entry counts and reject decoded query control characters.
- [x] Snapshot create/verify options through own data descriptors; reject getters, symbols, custom prototypes, and undeclared options.
- [x] Harden expected-signer normalization and bound/copy legacy public-key byte arrays.
- [x] Require genuine MajikKey private-brand validation; reject forged instances.
- [x] Use native URL and binary accessors; snapshot binary input before asynchronous parsing.
- [x] Reject polluted Object.prototype at SLink JSON ingress.
- [x] Document and test that outer user_id/MUID values are routing metadata; require authenticated MUID key resolution for identity trust.
- [x] Downgrade persisted verified status on untrusted JSON/bundle hydration.
- [x] Clear verified_at when state transitions away from verified.
- [x] Add deterministic seeded mutation fuzz tests for canonical URL, signature bytes, and timestamp tampering.
- [x] Run Node 22.12 and Node 24 CI; typecheck, lint, tests, build, and npm pack --dry-run.
- [ ] Review PR diff and merge.

## PR 5 — Documentation, parity, and release readiness

- [ ] Complete algorithm-profile documentation and examples.
- [ ] Complete the V1-to-V2 migration guide and compatibility matrix.
- [ ] Update API reference and exported package types.
- [ ] Update README, changelog, and release notes.
- [ ] Verify package-lock consistency with dependency manifests.
- [ ] Run Node 22.12 and Node 24 CI.
- [ ] Run typecheck, lint, full tests, build, and npm pack --dry-run.
- [ ] Review crypto-agility and compatibility invariants in the master plan.
- [ ] Prepare and publish SLink 2.0.0 after merge approval.
