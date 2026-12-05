# Majik SLink API and Persistence Contract

This document describes the version-2 SLink JSON model and the split-persistence bundle API. It supplements the README and TypeScript declarations.

## Version boundaries

| Contract | Version | Meaning |
|---|---:|---|
| SLink record | 2 | Full and compact SLink metadata schema |
| SLink bundle wrapper | 1 | JSON wrapper containing compact metadata and a detached MJKSIG Blob |
| Canonical URL signing protocol | 1 | Signed payload prefix remains `majik-slink-v1:` |
| MJKSIG container | Managed by majik-signature | Binary framing and CBOR payload version |

A change to the database projection or artifact storage layout does not, by itself, change the canonical signing protocol or invalidate signatures.

## Serialization types

### Full record

`MajikSLinkJSON` contains the complete self-contained signature JSON:

- `version`: exactly 2
- `id`, `user_id`, `muid`: non-empty bounded identifiers
- `domain`, `subdomain`, `path`, `url`: normalized URL metadata
- `hash`: lowercase 64-character SHA-256 hex digest
- `v_code`: `majik-slink:` plus the first 32 hash characters
- `source`, `claim_type`, `verification_method`, `status`: validated enum fields; source must match recognized platforms derived from the registered domain; unrecognized domains may use website or other
- `timestamp`, `verified_at`: canonical ISO-8601 UTC strings; `verified_at` records the most recent successful verification and may be null
- `signature`: full `MajikSignatureJSON`, with content type `majik-slink/url` and timestamp equal to the SLink timestamp

Full records reject unknown and missing root fields.

### Compact database record

`MajikSLinkCompactJSON` is exactly `MajikSLinkJSON` without `signature`. It retains the metadata needed for listing, filtering, and identifying the detached signature artifact. It is suitable for a Supabase JSONB column.

Compact records reject:
- A missing required metadata property.
- Unknown properties.
- An injected `signature` property.
- Invalid enums, malformed hashes/codes, invalid dates, inconsistent URL/domain/path metadata, or fields that exceed their limits.

### Bundle

`MajikSLinkBundle` contains exactly:

| Field | Contract |
|---|---|
| `version` | Wrapper version 1 |
| `compact` | Valid `MajikSLinkCompactJSON` |
| `mjksig` | Detached Blob using the Majik Signature MJKSIG format |

The wrapper version is independent of the SLink record version and MJKSIG container version.

## Public methods

| Method | Input | Return | Guarantees |
|---|---|---|---|
| `slink.toJSON()` | — | `MajikSLinkJSON` | Full detached JSON snapshot |
| `MajikSLink.fromJSON(input)` | Unknown full-record input | `MajikSLink` | Exact schema, data-only object graph, bounds, URL metadata and signature-structure validation |
| `slink.toCompact()` | — | `MajikSLinkCompactJSON` | Fresh metadata-only database projection |
| `slink.toBundle()` | — | `MajikSLinkBundle` | Fresh compact projection and one-signature detached MJKSIG Blob |
| `MajikSLink.fromBundle(bundle)` | Bundle | `Promise<MajikSLink>` | Preflights compact data and artifact size; validates container, requires one signature, verifies signature and checks canonical hash/code |
| `MajikSLink.fromBundle(compact, artifact)` | Compact record and FileLike | `Promise<MajikSLink>` | Same validation as bundle overload |
| `slink.serialize()` | — | Base64 string | Full JSON transport using canonical padded Base64 |
| `MajikSLink.deserialize(base64)` | Base64 string | `MajikSLink` | Encoded-size cap, canonical Base64, fatal UTF-8, bounded JSON preflight and full-schema validation |
| `slink.verify(publicKeys?)` | Optional trusted key set | Verification result | Verifies the signature over the canonical URL; embedded keys are used if none are supplied |

### Recommended persistence flow

1. Call `slink.toBundle()`.
2. Store `bundle.compact` in the database row.
3. Store `bundle.mjksig` in object storage under a deterministic key derived from owner ID and SLink ID, for example `slink/users/<user-id>/<slink-id>.mjksig`.
4. Prefer uploading the artifact before inserting the database row. Make uploads idempotent and clean up an orphaned artifact if the database write fails.
5. Load the artifact only when the caller needs a complete SLink or cryptographic verification; do not fetch it for ordinary list views.
6. Reconstruct with `await MajikSLink.fromBundle(compactRecord, artifact)`.

The SDK does not depend on Supabase, Cloudflare R2, or any object-storage provider. It does not persist an `r2_key` or storage-provider-specific field in the SLink record.

## Input limits

The SLink-specific limits are exported from the package entry point:

| Constant | Value |
|---|---:|
| `MAX_SLINK_JSON_BYTES` | 262,144 bytes (256 KiB) |
| `MAX_SLINK_MJKSIG_BYTES` | 262,144 bytes (256 KiB, complete artifact) |
| `MAX_SLINK_URL_CHARS` | 8,192 UTF-16 code units |
| `MAX_SLINK_IDENTIFIER_CHARS` | 256 UTF-16 code units |
| `MAX_SLINK_JSON_DEPTH` | 16 |
| `MAX_SLINK_JSON_NODES` | 2,048 |

The URL ceiling applies before URL parsing. URLs containing embedded username/password credentials are rejected. The JSON ceiling applies to object ingress, JSON transport, and serialization. Base64 encoded length is bounded before decoding. The artifact ceiling is checked before Blob reads or binary parser invocation.

## Hostile-input policy

The public deserialization APIs treat caller-supplied input as untrusted.

JSON object ingress:
- Requires plain objects with own enumerable data properties.
- Never invokes accessor getters.
- Rejects cyclic references, exotic prototypes, sparse arrays, symbol keys, forbidden prototype-related keys, non-finite numbers, non-JSON values, and inputs exceeding byte, depth, or node limits.
- Deep-copies accepted data before it is passed to the signature parser.

Base64 ingress:
- Requires canonical padded Base64.
- Rejects alternate/noncanonical encodings, oversized encoded input, oversized decoded input, and malformed UTF-8.
- Applies JSON nesting and graph limits before model reconstruction.

Binary ingress:
- Accepts only Blob/File, Uint8Array, or ArrayBuffer.
- Rejects empty and over-limit artifacts before reading/copying.
- Copies byte-array and ArrayBuffer input before passing it to the MJKSIG parser.
- Relies on the Majik Signature container parser for binary framing, supported container versions, CBOR structural validation, and trailing-data rejection.

These checks reduce parser and resource-exhaustion attack surface. They do not guarantee that an application is secure if it uses the parsed URL to make network requests; applications must independently prevent SSRF, enforce safe redirect handling, resolve and filter destination IPs, and apply network timeouts.

## Defensive-copy and mutability contract

- The public SLink instance is frozen.
- SLink status changes are performed only through the explicit `markPending()`, `markVerified()`, `markFailed()`, and `markSignatureInvalid()` methods. `create()` can only initialize as `unverified` or `pending`; `markVerified(publicKeys?)` refuses reference claims and requires a valid signature plus matching hash/code. Pass MUID-authenticated public keys when signer identity matters; otherwise it verifies against embedded keys only. Reference claims cannot enter pending or failed challenge states.
- A verified record must have a non-null `verified_at`; reference claims cannot have verified status.
- `timestamp` and `verifiedAt` return new Date instances.
- `signature` returns an independent MajikSignature instance.
- `signatureJSON`, `toJSON()`, and `toCompact()` return detached data snapshots.
- `toBundle()` creates a new compact snapshot and a new Blob on each call.

## Cryptographic trust boundary

A successful `fromBundle()` establishes that:
1. The artifact is a structurally valid MJKSIG container accepted by Majik Signature.
2. It contains exactly one SLink URL signature.
3. The signature verifies against its embedded public keys over the SLink canonical URL.
4. The compact hash and verification code match that canonical URL.

The v1 canonical payload intentionally covers registered domain, subdomain, and path only. Scheme, port, query string, and fragment are not signed. Consequently, two URLs that differ only in those components produce the same SLink digest. The original `url` field retains the input URL, but embedded username/password credentials are rejected. Do not use unsigned scheme, port, query, or fragment metadata as a trusted fetch target. This matters for routes such as YouTube `/watch?v=...`, where video identity exists in the query string. Use this v1 format for the page/domain-path identity it actually signs, not as proof of a unique query-identified resource.

This is not proof that the embedded keys belong to the claimed MUID. The SLink signature authenticates the canonical URL payload and its signed timestamp; fields such as id, user_id, muid, source, claim_type, verification_method, status, and verified_at are application/database metadata and are not bound by that URL signature. Protect these fields with server-side authorization and database policies. In particular, never treat a client-supplied status of verified as proof that an ownership challenge was completed.

Authenticate the key-to-MUID relationship through a trusted MUID source and supply those trusted public keys to verify() when identity authenticity matters. Independently perform DNS TXT or page-content challenge verification for ownership/attribution claims. Embedded public keys prove cryptographic consistency, not real-world identity or control of a URL.

## Runtime and CI

- Runtime requirement: Node.js `>=22.12.0`.
- CI matrix: Node.js `22.12.0` and `24`.
- Release validation: `npm run release:check` runs type checking, tests, build, and `npm pack --dry-run`.
- Focused adversarial suite: `npm run test:hardening`.
