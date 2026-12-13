# Majik SLink — Crypto Agility and Signature V2 Master Plan

**Status:** Active  
**Baseline:** SLink record v2 / canonical payload v1 / Majik Signature 2.2.x / Majik Key 1.4.x

## 1. Purpose

Evolve Majik SLink into a version-aware, crypto-agile URL identity and ownership-attestation protocol. SLink owns URL identity, canonicalization, claim semantics, challenge workflows, and application-level signing-profile policy. Cryptographic algorithms and key identity remain delegated to Majik Signature and Majik Key.

The default signing profile remains **Ed25519 + ML-DSA-87**. Alternative registered signature profiles are explicitly selectable through SLink creation options and delegated to the Majik Signature registry.

## 2. Responsibility boundaries

| Component | Owns |
|---|---|
| Majik Key | Permanent namespaced KeyId values, key derivation/storage, key lifecycle, public-key material, and algorithm purpose/status metadata |
| Majik Signature | Signature/hash handler registries, algorithm validation, V1/V2 signature protocols, signing payloads, signer records, verification, and MJKSIG envelopes |
| Majik SLink | URL normalization, query policy, canonical resource identity, claims/challenges, signer-profile policy, and SLink persistence model |

SLink must not implement cryptographic primitives or maintain a second algorithm registry.

## 3. Protocol invariants

1. The default new-signature profile is classic:ed25519 + pq:ml-dsa-87.
2. An explicit future algorithm selection is honored exactly; no silent algorithms are added, removed, or substituted.
3. Only signature-purpose KeyIds with an available Majik Signature handler may sign. KEM, key-agreement, wallet, reserved, unsupported, and unimplemented IDs fail closed.
4. Signer identity is distinct from signature validity. Embedded keys support standalone cryptographic verification; identity trust requires authenticated MUID or another trusted source.
5. SLink hash and verification code are recomputed from the same canonical URL bytes used for signature verification.
6. Scheme, port, and fragment remain outside the existing canonical commitment unless a future canonical protocol version explicitly changes that contract.
7. Query policy and selected query entries remain bound by the canonical payload.
8. Record status and challenge completion are application metadata. A valid signature alone does not prove domain ownership or page control.
9. Parsing is not verification. Untrusted JSON and binary artifacts retain strict schema, size, prototype, and canonical-encoding validation.
10. Version dispatch is explicit. A failed V2 verification never triggers V1 fallback.

## 4. Independent version contracts

| Contract | Current / target |
|---|---|
| SLink JSON record | v2; unchanged by the Signature V2 migration |
| SLink compact record | Same metadata schema as full record, excluding signature |
| SLink bundle wrapper | v1; compact metadata plus detached MJKSIG |
| Canonical URL payload | majik-slink-v1:; unchanged for the signature migration |
| Nested signature | Write Signature V2; accept and normalize legacy Signature V1 |
| MJKSIG artifact | Write V2 CBOR envelope; read legacy V1 containers through the V2 migration reader |

A signing-algorithm change does not itself change resource identity. Do not change the SLink record version, bundle version, canonical prefix, URL hash, or verification-code format merely to adopt Signature V2 or add a signature algorithm. A future canonical payload change requires a separately versioned protocol migration.

## 5. Default profile and future agility

The default profile is the sorted set:

- classic:ed25519
- pq:ml-dsa-87

The public signing option is algorithms?: readonly KeyId[] on MajikSLink.create(). Resolve it through Majik Signature's registry. DEFAULT_SLINK_SIGNATURE_ALGORITHMS is a fixed snapshot of the default pair, not an implicit dependency on a future Majik Signature default.

The V2 record's keys[].id and signatures[].alg are authoritative. The outer SLink JSON should not duplicate algorithm lists unless a later protocol requirement demonstrates a need. Convenience getters such as algorithms and signerId should derive from the nested immutable record.

Experimental algorithms require explicit selection and must be labelled experimental. Unknown, reserved, unsupported, non-signature, or unimplemented identifiers are rejected.

## 6. Verification and trust model

- New SLink records verify through Signature V2's asynchronous API.
- Trusted V2 signer input uses ExpectedSignerV2 containing a signer fingerprint and algorithm-indexed public keys.
- The legacy MUID V1 descriptor may be normalized to Ed25519 and ML-DSA-87 KeyIds for historical default-profile compatibility.
- Standalone verification uses public keys embedded in the immutable record.
- Trusted verification compares the signer identity and complete required key set. The optional requiredAlgorithms policy enforces exact algorithm-set equality.
- MUID resolution must return trusted descriptors for exact KeyIds; it must not infer a signing key from a fingerprint alone.
- DNS TXT and page-content challenges remain separate from cryptographic verification.

## 7. Serialization and compatibility

- SLink full JSON and compact JSON remain strict, exact-schema models.
- V1 signature JSON is accepted only as a legacy input format. Normalize it through Majik Signature's explicit V1-to-V2 migration function while preserving historical payloadVersion; never re-sign it.
- New full JSON embeds Signature V2 JSON.
- New detached artifacts use the V2 MJKSIG CBOR envelope.
- The V2 envelope reader is used for reconstruction and retains legacy MJKSIG read compatibility.
- Exactly one SLink signature is permitted in its detached artifact.
- The detached signature content type remains majik-slink/url, and its timestamp matches the outer SLink timestamp.
- Review input ceilings against every newly permitted algorithm and the MJKSIG envelope maximum. Do not broadly relax size limits.

## 8. PR roadmap

### PR 1 — Signature V2 migration (this PR)

Upgrade Majik Key and Majik Signature dependencies; write immutable Signature V2 records and V2 MJKSIG envelopes; make verification and verified-state transitions asynchronous; accept legacy V1 signature JSON and detached artifacts without re-signing; update tests and API documentation.

### PR 2 — Crypto-agile signing profiles (implemented in this PR)

Export the fixed default profile constant and configurable namespaced KeyIds; resolve only registered signature handlers; validate selected keys by purpose, status, availability, and key presence; expose algorithm/signer metadata; support trusted V2 descriptors and exact required-algorithm policy end to end. Test stable SLH-DSA and explicitly selected experimental Falcon profiles. No outer SLink schema or canonical-payload change is introduced.

### PR 3 — Serialization and security hardening (implemented in this PR)

Set bounded 1 MiB JSON and MJKSIG ceilings with measured profile headroom while remaining below the upstream 16 MiB Signature parser cap; reject unrelated envelope metadata in SLink artifacts; add algorithm-set substitution, key mismatch, unknown ID, reserved ID, KEM rejection, duplicate ID, missing private key, malformed CBOR, tampering, profile-aware budget, and JSON/Base64/detached-CBOR round-trip tests. Majik Signature remains the authority for signature-record structure and CBOR decoding; SLink adds only its application-specific envelope constraints.

### PR 4 — Final adversarial security hardening (implemented in PR #9; merge pending)

Complete one final SLink-specific security pass without duplicating cryptographic and container tests already owned by Majik Key and Majik Signature:

- Bound decoded URL query-entry counts and reject control characters after URL decoding.
- Snapshot create/verify option objects through own data descriptors; reject getters, custom prototypes, symbols, and undeclared options.
- Harden expected-signer normalization so SLink never invokes attacker-controlled getters before Majik Signature validates signer records.
- Prove MajikKey inputs are genuine instances through native private-brand getters; reject forged prototypes and Proxy wrappers.
- Read URL and binary artifact state through native platform accessors; copy input bytes before asynchronous parsing and reject shared-memory artifacts.
- Reject polluted Object.prototype at SLink JSON ingress.
- Treat persisted `verified` status as untrusted metadata and downgrade it during JSON/bundle hydration until the application re-runs its external DNS/page challenge.
- Clear stale verification timestamps on non-verified state transitions.
- Add deterministic, seeded SLink-specific mutation fuzzing for URL/canonical payload, signature-byte, and timestamp tampering.

Majik Signature continues to own algorithm/key/signature validation and MJKSIG CBOR parsing. Majik Key continues to own key material and key-instance lifecycle. SLink adds only URL, metadata, option, and trust-boundary protections.

### PR 5 — Documentation, parity, and release readiness

Complete README/API reference, migration guide, examples, changelog, package exports, CI, release checks, and versioning. Validate npm package contents. Release SLink 2.0.0 only after all required PRs are merged and CI passes.

## 9. Release gates

- TypeScript typecheck and production build pass.
- Full Vitest suite passes on the supported Node matrix.
- Legacy V1 JSON and MJKSIG fixtures verify after normalization.
- New V2 JSON and detached CBOR artifacts round-trip and verify.
- Default profile is fixed and explicitly tested.
- Caller-selected profiles are deterministic and never silently modified.
- Every signature and public key is validated against its declared KeyId.
- No KEM or non-signature KeyId is accepted as a signing algorithm.
- Tampered URL, query policy, signature bytes, key IDs, signer keys, hash, and verification code are rejected.
- MUID identity verification remains separate from embedded-key self-consistency.
- A persisted `verified` status is never trusted after untrusted JSON/bundle hydration; external challenge evidence must be re-established by the application.
- npm pack --dry-run confirms documented package files and exports.
