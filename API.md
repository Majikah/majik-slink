# Majik SLink API and Persistence Contract

This document describes the version-2 SLink JSON model and the split-persistence bundle API. It supplements the README and TypeScript declarations.

## Version boundaries

| Contract | Version | Meaning |
|---|---:|---|
| SLink record | 2 | Full and compact SLink metadata schema |
| SLink bundle wrapper | 1 | JSON wrapper containing compact metadata and a detached MJKSIG Blob |
| Canonical URL signing protocol | 1 | Signed payload prefix remains `majik-slink-v1:`; canonical data includes the persisted query policy and selected query entries |
| MJKSIG container | Managed by majik-signature | Binary framing and CBOR payload version |

The query-policy addition deliberately retains the existing `majik-slink-v1:` prefix. There are no live SLink records to migrate; the model remains record version 2 and requires the new `query_params` field.

## Serialization types

### Full record

`MajikSLinkJSON` contains the complete self-contained signature JSON:

- `version`: exactly 2
- `id`, `user_id`, `muid`: non-empty bounded identifiers
- `domain`, `subdomain`, `path`, `url`: normalized URL metadata
- `query_params`: canonical signed policy; `all`, `allowlist` with sorted unique `keys`, or `none`
- `hash`: lowercase 64-character SHA-256 hex digest
- `v_code`: `majik-slink:` plus the first 32 hash characters
- `source`, `claim_type`, `verification_method`, `status`: validated enum fields; source must match recognized platforms derived from the registered domain; unrecognized domains may use website or other
- `timestamp`, `verified_at`: canonical ISO-8601 UTC strings; `verified_at` records the most recent successful verification and may be null
- `signature`: full `MajikSignatureV2JSON` record with content type `majik-slink/url` and timestamp equal to the SLink timestamp. Legacy `MajikSignatureJSON` is accepted and normalized to V2 without re-signing.

Full records reject unknown and missing root fields.

### Compact database record

`MajikSLinkCompactJSON` is exactly `MajikSLinkJSON` without `signature`. It retains the metadata needed for listing, filtering, and identifying the detached signature artifact. It is suitable for a Supabase JSONB column.

The query policy accepts exactly one of these shapes:

```typescript
{ mode: "all" }
{ mode: "allowlist", keys: ["v"] }
{ mode: "exclude", keys: ["utm_source", "ref"] }
{ mode: "none" }
```

The default is `{ mode: "all" }`. Allowlist and exclusion keys are matched case-sensitively after `URLSearchParams` decoding, deduplicated, sorted, and bounded to 64 names of at most 256 characters each. Allowlist signs only matching entries; exclude signs every entry except matching names. Remaining query occurrences retain their original order and duplicates. Empty key lists are invalid; use `all` for no exclusions or `none` to exclude every query value. The resolved policy is persisted as `query_params` and is part of the signed canonical payload.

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

## URL utility subpath

Import URL helpers from `@majikah/majik-slink/utils`; this entry point does not require importing the main `MajikSLink` class.

| Helper | Input | Result |
|---|---|---|
| `toURL(input)` | String or URL | Fresh WHATWG URL object; throws for invalid absolute URLs |
| `normalizeSLinkUrl(input)` | String or URL | Fresh URL object normalized and validated against SLink's HTTP(S), credential, length, and registered-domain rules |
| `filterUrlQueryParams(input, { mode: "include" \| "exclude", keys })` | String or URL plus decoded parameter names | Fresh URL with only matching entries (`include`) or all except matching entries (`exclude`); preserves order and duplicates |
| `isSLinkEligibleUrl(input)` | String or URL | Boolean; does not throw for invalid or ineligible URLs |
| `getUrlInfo(input)` | String or URL | Complete normalized `UrlInfo`; throws `MajikSLinkValidationError` when ineligible |

The query filter is a preprocessing helper, separate from the cryptographic `queryParams` policy. Its `include` and `exclude` modes accept an empty key list: an empty include list removes all query entries, while an empty exclude list leaves them all. Query names are compared case-sensitively after WHATWG `URLSearchParams` decoding. Filtering returns a new URL and never mutates a caller-provided URL instance.

The subpath also re-exports the existing lower-level URL helpers: `parseUrlInfo`, `buildCanonical`, `detectSource`, `defaultVerificationMethod`, and `normalizeQueryParamsPolicy`, along with their public supporting types.

URL eligibility means the value is syntactically valid for SLink and resolves to a registered public-suffix domain. It is not ownership verification, an SSRF check, or a guarantee that making a network request to the URL is safe.

## Crypto-agile signing profiles

The package exports `DEFAULT_SLINK_SIGNATURE_ALGORITHMS`, a frozen snapshot of `classic:ed25519` and `pq:ml-dsa-87`. SLink passes this explicit profile to Majik Signature by default; it does not depend on a future change to the dependency's own default.

```typescript
import { KeyId, MajikKey } from "@majikah/majik-key";
import {
  DEFAULT_SLINK_SIGNATURE_ALGORITHMS,
  MajikSLink,
} from "@majikah/majik-slink";

const slink = await MajikSLink.create(url, key, userId, muid, {
  algorithms: [KeyId.ML_DSA_65],
});

console.log(slink.algorithms); // ["pq:ml-dsa-65"]
console.log(slink.signerId);  // Majik Key fingerprint

const result = await slink.verify(undefined, {
  requiredAlgorithms: [KeyId.ML_DSA_65],
});
```

`MajikSLinkCreateOptions.algorithms` accepts a readonly array of namespaced `KeyId` values. The array must be non-empty and duplicate-free. SLink delegates resolution to Majik Signature's `resolveSignatureAlgorithms()`; the Signature registry checks Majik Key purpose, status, implementation, and handler availability. KEM, key-agreement, wallet, reserved, unsupported, unimplemented, unknown, and duplicate IDs fail closed. The caller's exact profile is preserved; no default algorithm is appended and no requested algorithm is substituted.

Every selected private key must already be present on the unlocked `MajikKey`. Provision optional keys when creating the account with `MajikKey.create(mnemonic, passphrase, label, { keys })`, or add them through `key.addKeys(ids, mnemonic, passphrase)`. SLink validates the selected key IDs before calling Signature V2 to sign.

The `algorithms` and `signerId` getters are derived from the nested immutable Signature V2 record. The outer SLink JSON schema does not duplicate these fields. The Signature V2 record remains the authoritative source for key IDs and signatures.

`MajikSLinkVerificationOptions.requiredAlgorithms` is an **exact-set policy**. A record passes only when its full algorithm set equals the required set; it is not a subset/minimum requirement. Pass it as the second argument to `slink.verify(expectedSigner?, options?)`, the third argument to `MajikSLink.verifySignature(slink, expectedSigner?, options?)`, or the second argument to `slink.markVerified(expectedSigner?, options?)`. Legacy V1 SLink records retain their historical Ed25519 + ML-DSA-87 signing profile.

Stable SLH-DSA profiles and explicitly selected experimental handlers (such as the registered Falcon Round 3 implementations) are available where Majik Signature exposes them. Experimental status is inherited from the Majik Key registry; SLink does not promote experimental algorithms to stable.

Profile selection does not change SLink record version 2, bundle wrapper version 1, canonical prefix `majik-slink-v1:`, URL hash, or verification-code format.

## Public methods

| Method | Input | Return | Guarantees |
|---|---|---|---|
| `MajikSLink.create(url, key, userId, muid, options?)` | String or URL instance plus optional query policy and `algorithms` KeyIds | `Promise<MajikSLink>` | Copies and normalizes the URL input, validates the exact selected signature profile and key availability, then binds the query policy and selected entries |
| `MajikSLink.generateChallenge(url, policy?)` | String or URL instance plus optional query policy | `Promise<SLinkCodePreview \| null>` | Preview hash/code uses the same normalized URL and policy-aware canonicalization |
| `slink.toJSON()` | — | `MajikSLinkJSON` | Full detached JSON snapshot |
| `MajikSLink.fromJSON(input)` | Unknown full-record input | `MajikSLink` | Exact schema, data-only object graph, bounds, URL metadata and signature-structure validation |
| `slink.toCompact()` | — | `MajikSLinkCompactJSON` | Fresh metadata-only database projection |
| `slink.toBundle()` | — | `MajikSLinkBundle` | Fresh compact projection and one-signature detached MJKSIG Blob |
| `MajikSLink.fromBundle(bundle)` | Bundle | `Promise<MajikSLink>` | Preflights compact data and artifact size; validates container, requires one signature, verifies signature and checks canonical hash/code |
| `MajikSLink.fromBundle(compact, artifact)` | Compact record and FileLike | `Promise<MajikSLink>` | Same validation as bundle overload |
| `slink.serialize()` | — | Base64 string | Full JSON transport using canonical padded Base64 |
| `MajikSLink.deserialize(base64)` | Base64 string | `MajikSLink` | Encoded-size cap, canonical Base64, fatal UTF-8, bounded JSON preflight and full-schema validation |
| `await slink.verify(expectedSigner?, options?)` | Optional `ExpectedSignerV2` or legacy V1 key descriptor and `MajikSLinkVerificationOptions` | `Promise<VerificationResultV2>` | Verifies the canonical URL; embedded keys are used by default and `requiredAlgorithms` can require an exact profile |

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
| `MAX_SLINK_JSON_BYTES` | 1,048,576 bytes (1 MiB) |
| `MAX_SLINK_MJKSIG_BYTES` | 1,048,576 bytes (1 MiB, complete artifact) |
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
- Requires the normalized envelope to contain only `version`, `alg`, and one `signatures` entry; unrelated envelope policies, seals, chain anchors, and file-version metadata are rejected.
- Relies on the Majik Signature container parser for binary framing, supported container versions, CBOR structural validation, and trailing-data rejection.

These checks reduce parser and resource-exhaustion attack surface. They do not guarantee that an application is secure if it uses the parsed URL to make network requests; applications must independently prevent SSRF, enforce safe redirect handling, resolve and filter destination IPs, and apply network timeouts.

## Defensive-copy and mutability contract

- The public SLink instance is frozen.
- SLink status changes are performed only through the explicit `markPending()`, `markVerified()`, `markFailed()`, and `markSignatureInvalid()` methods. `create()` can only initialize as `unverified` or `pending`; `await markVerified(expectedSigner?, options?)` refuses reference claims and requires a valid Signature V2 record plus matching hash/code. Pass MUID-authenticated algorithm-tagged keys when signer identity matters; otherwise it verifies against embedded keys only. The optional required-algorithm policy must match the exact signature profile. Reference claims cannot enter pending or failed challenge states.
- A verified record must have a non-null `verified_at`; reference claims cannot have verified status.
- `timestamp` and `verifiedAt` return new Date instances.
- `signature` returns an independent `MajikSignatureRecordV2` instance.
- `signatureJSON`, `toJSON()`, and `toCompact()` return detached data snapshots.
- `toBundle()` creates a new compact snapshot and a new Blob on each call.

## Cryptographic trust boundary

A successful `fromBundle()` establishes that:
1. The artifact is a structurally valid MJKSIG container accepted by Majik Signature.
2. It contains exactly one SLink URL signature.
3. The signature verifies against its embedded public keys over the SLink canonical URL.
4. The compact hash and verification code match that canonical URL.

The v1 canonical payload covers registered domain, subdomain, path, the persisted `query_params` policy, and the selected query name/value pairs. The default `{ mode: "all" }` signs every query entry. `{ mode: "allowlist", keys: ["v"] }` signs only the matching YouTube video ID and ignores unlisted tracking or context parameters. `{ mode: "exclude", keys: ["utm_source", "ref"] }` signs every query entry except those named keys. `{ mode: "none" }` signs no query values. The policy itself is part of the canonical payload, so changing the mode or its key list invalidates the signature.

Query names are matched case-sensitively after WHATWG `URLSearchParams` decoding. Duplicate occurrences of signed entries and their original order are retained. Allowlist and exclusion keys are deduplicated and sorted in the stored policy. No parameter names are automatically classified as tracking noise. Scheme, port, and fragment remain unsigned; excluded query values are also unauthenticated and must not be used as trusted resource selectors or fetch targets. Embedded username/password credentials are rejected.

This is not proof that the embedded keys belong to the claimed MUID. The SLink signature authenticates the canonical URL payload and its signed timestamp; fields such as id, user_id, muid, source, claim_type, verification_method, status, and verified_at are application/database metadata and are not bound by that URL signature. Protect these fields with server-side authorization and database policies. In particular, never treat a client-supplied status of verified as proof that an ownership challenge was completed.

Authenticate the key-to-MUID relationship through a trusted MUID source and supply an `ExpectedSignerV2` descriptor to `verify()` when identity authenticity matters. The legacy V1 MUID public-key descriptor is also accepted and normalized to its Ed25519 and ML-DSA-87 KeyIds. For alternate profiles, ensure the trusted descriptor contains the exact algorithm-tagged public keys. Use `requiredAlgorithms` when an application policy demands one exact profile. Independently perform DNS TXT or page-content challenge verification for ownership/attribution claims. Embedded public keys prove cryptographic consistency, not real-world identity or control of a URL.

## Runtime and CI

- Runtime requirement: Node.js `>=22.12.0`.
- CI matrix: Node.js `22.12.0` and `24`.
- Release validation: `npm run release:check` runs type checking, tests, build, and `npm pack --dry-run`.
- Focused adversarial suite: `npm run test:hardening`.


## Signature protocol compatibility

- New SLinks are signed with Majik Signature V2. The default profile remains `classic:ed25519` + `pq:ml-dsa-87`.
- Existing SLink JSON containing a V1 signature record remains readable. It is normalized with the explicit V1-to-V2 migration function while preserving the historical payload version; it is not re-signed.
- New detached artifacts use the V2 CBOR envelope. The V2 reader accepts legacy V1 MJKSIG containers and normalizes their records.
- Signature verification is asynchronous. Await `verify()`, `verifySignature()`, and `markVerified()`.
- SLink record version, bundle wrapper version, canonical URL version, and nested signature version are independent contracts. The canonical prefix remains `majik-slink-v1:` so changing the signature protocol does not change the canonical URL or verification code.
