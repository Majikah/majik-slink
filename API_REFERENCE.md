# Majik SLink API Reference

This document is the detailed reference for the published `@majikah/majik-slink` package. The short installation and usage guide is in [README.md](README.md).

## 1. Runtime and package entry points

- Node.js: `>=22.12.0`.
- Main entry: `@majikah/majik-slink`.
- URL utilities: `@majikah/majik-slink/utils`.
- ESM package with TypeScript declaration files.
- Tested in CI on Node.js 22.12.0 and 24.

```bash
npm install @majikah/majik-slink @majikah/majik-key @majikah/majik-signature
```

The main entry exports `MajikSLink`, public SLink types, error classes, protocol/size constants, and selected low-level URL helpers. The `/utils` subpath exports URL parsing, normalization, filtering, eligibility, and query-policy helpers. See the published declaration files for exact TypeScript signatures.

## 2. Independent version contracts

| Contract | Version | Meaning |
|---|---:|---|
| SLink JSON record | 2 | Full and compact metadata schema |
| SLink bundle wrapper | 1 | Compact metadata plus detached MJKSIG Blob |
| Canonical URL protocol | 1 | Prefix remains `majik-slink-v1:` |
| Nested signature | Writes V2 | Legacy V1 signature JSON remains readable |
| MJKSIG container | Majik Signature-owned | Binary header and CBOR payload are validated by Majik Signature |

A signature-protocol or algorithm change does not itself change the SLink canonical URL. Any future change to canonical URL fields or semantics requires a separately versioned canonical protocol.

## 3. Core concepts and trust boundaries

SLink separates three questions:

1. **Cryptographic integrity:** does the signature validate against the included public keys for the canonical URL payload?
2. **Signer identity:** do those public keys belong to the MUID/identity claimed by the application?
3. **URL control:** has the signer completed the required DNS TXT or page-content challenge for the claim?

`verify()` answers the first question. Supplying trusted public keys also lets it check that the signature is from the expected signer/key set. It does not perform DNS lookups, fetch pages, or establish URL control. Applications are responsible for the external identity and challenge checks.

The outer `user_id` and `muid` fields are application routing metadata; they are not part of the canonical URL payload. Never treat those fields, an embedded key, or a persisted `status: "verified"` value as independent proof of real-world identity or URL control.

## 4. Creating an SLink

### `MajikSLink.create(rawUrl, key, userId, muid, options?)`

Returns `Promise<MajikSLink>`.

- `rawUrl`: absolute URL string or WHATWG `URL` instance. It is copied and normalized. Only HTTP(S) URLs without embedded username/password credentials and with a registered public-suffix domain are eligible.
- `key`: genuine, unlocked `MajikKey` with every selected signing key provisioned.
- `userId`: bounded, non-empty application user identifier.
- `muid`: bounded, non-empty MUID/routing identifier. Its relationship to the signing key is not independently authenticated by the SLink canonical URL.
- `options`: optional `MajikSLinkCreateOptions`.

`MajikSLinkCreateOptions`:

| Property | Meaning |
|---|---|
| `id?: string` | Optional SLink identifier. A random 16-byte hexadecimal ID is generated when omitted. |
| `timestamp?: Date` | Optional signing timestamp. Must be a valid Date. |
| `status?: "unverified" \| "pending"` | Initial local workflow state; defaults to `unverified`. Cannot initialize as verified. |
| `claimType?: SLinkClaimType` | `ownership`, `attribution`, or `reference`; defaults to `ownership`. |
| `verificationMethod?: SLinkVerificationMethod` | `dns_txt`, `page_content`, or `null`; default is derived from claim type. |
| `queryParams?: SLinkQueryParamsPolicy` | Policy selecting which URL query entries are committed by the signature. |
| `algorithms?: readonly KeyId[]` | Exact set of namespaced signature-purpose KeyIds to use. |

Claim/method constraints:

- `ownership`: defaults to `dns_txt`; may use `page_content`.
- `attribution`: requires `page_content`.
- `reference`: requires `null` and cannot enter pending/verified/failed challenge states.

Creation signs the canonical URL. It does not scrape the page, resolve DNS, authenticate the MUID, or prove the claim.

### Claims and verification methods

| Claim | Intended relationship | External application check |
|---|---|---|
| `ownership` | The signer claims control of the domain | DNS TXT or page-content challenge, according to the selected method |
| `attribution` | The signer claims control of content at the URL, not its domain/DNS | Page-content challenge |
| `reference` | The signer attests that the URL is relevant, without claiming control | No independent control proof; present as an attestation, not verified ownership |

The SDK supplies `dnsRecordName` and `dnsRecordValue` for DNS TXT workflows. It does not query DNS or scrape content.

## 5. URL canonicalization and query policies

The current canonical payload is identified by `majik-slink-v1:` and covers:

- Registered domain components: subdomain, second-level domain, and top-level domain.
- Normalized pathname.
- The query-parameter policy itself.
- The selected decoded query name/value entries, retaining their original order and duplicate occurrences.

The protocol deliberately does **not** commit the URL scheme, port, fragment, or query values omitted by the selected policy. Embedded credentials are rejected.

Supported `SLinkQueryParamsPolicy` shapes:

```typescript
{ mode: "all" }
{ mode: "allowlist", keys: ["v"] }
{ mode: "exclude", keys: ["ref", "utm_source"] }
{ mode: "none" }
```

| Mode | Canonical query entries |
|---|---|
| `all` | Every query entry; default |
| `allowlist` | Entries whose decoded names match one of the listed keys |
| `exclude` | Every entry except those whose decoded names match a listed key |
| `none` | No query entries |

Names are compared case-sensitively after WHATWG `URLSearchParams` decoding. Duplicate matching entries and their relative order are preserved. Allowlist and exclusion key arrays are normalized to sorted, unique names before persistence. Empty key arrays are invalid for signed policies. The policy itself is signed, so changing its mode or keys invalidates verification.

Do not use excluded query values as trusted resource selectors or fetch destinations. Query parameters are not automatically classified as tracking metadata.

## 6. Crypto-agile signing profiles

The package exports `DEFAULT_SLINK_SIGNATURE_ALGORITHMS`, a frozen snapshot of:

- `classic:ed25519`
- `pq:ml-dsa-87`

SLink explicitly passes this profile to Majik Signature; it does not follow future changes to the dependency's own default. A caller may request a different exact set through `options.algorithms`.

```typescript
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikSLink } from "@majikah/majik-slink";

const mnemonic = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  mnemonic,
  passphrase,
  "ML-DSA-65 key",
  { keys: [KeyId.ML_DSA_65] },
);

const slink = await MajikSLink.create(url, key, userId, muid, {
  algorithms: [KeyId.ML_DSA_65],
});

const result = await slink.verify(undefined, {
  requiredAlgorithms: [KeyId.ML_DSA_65],
});
```

Rules:

- The requested list must be non-empty and contain no duplicate IDs.
- All selected private keys must already exist on the unlocked MajikKey.
- SLink delegates purpose, status, support, and handler checks to the Majik Signature/Majik Key registries.
- KEM, key-agreement, wallet, reserved, unknown, unsupported, unavailable, or unimplemented IDs fail closed.
- SLink never silently appends the default pair or substitutes a requested algorithm.
- Stable SLH-DSA profiles and explicitly experimental handlers are available only where the upstream registries expose them.

`MajikSLinkVerificationOptions.requiredAlgorithms` enforces **exact-set equality**. It is not a minimum or subset policy. The complete algorithm set on the signature must equal the requested set.

The `algorithms` and `signerId` convenience getters are derived from the nested Signature V2 record. Those values are not duplicated in the outer SLink JSON.

## 7. Verification APIs

### `slink.verify(expectedSigner?, options?)`

Returns `Promise<VerificationResultV2>`.

- With no `expectedSigner`, verification uses the public keys embedded in the signature. This proves signature consistency, not MUID identity.
- With an `ExpectedSignerV2` (or the supported legacy V1 public-key descriptor), verification also checks against the supplied expected signer/key material.
- `options.requiredAlgorithms` optionally requires an exact algorithm set.
- Verification recomputes the canonical payload, verifies the Signature V2 record, then checks the stored SHA-256 hash and verification code.
- It does not perform DNS, page-content, HTTP, or MUID registry lookups.

The outer `user_id` and `muid` fields are not signer credentials. Resolve the expected MUID through an authenticated source and pass the resulting trusted key descriptor.

### `MajikSLink.verifySignature(slink, expectedSigner?, options?)`

Static equivalent of `slink.verify()`. It accepts a genuine `MajikSLink` instance or a full `MajikSLinkJSON` input. JSON input is structurally parsed first and then cryptographically verified.

### `MajikSLink.generateChallenge(rawUrl, queryParams?)`

Returns `Promise<SLinkCodePreview | null>`. Generates the canonical hash and verification code without signing or constructing a SLink. Returns `null` when the URL or policy is invalid/ineligible. The returned preview uses the same canonicalization rules as `create()`.

A preview code is not proof that a page contains it or that a DNS record exists.

## 8. Status workflow

SLink status is application workflow metadata, not an externally verifiable proof by itself.

| Status | Meaning |
|---|---|
| `unverified` | Created; external claim check has not been recorded as successful |
| `pending` | Application reports that a challenge check is in progress |
| `verified` | Application reports successful claim checks and has called `markVerified()` |
| `failed` | Application reports that the required challenge was not found |
| `sig_invalid` | Application reports that the signature failed verification |

Available methods:

- `markPending()`: set pending and clear `verifiedAt`; not available to reference claims.
- `markVerified(expectedSigner?, options?)`: asynchronously verifies the signature/hash and sets the in-memory status to verified. It does **not** run DNS/page checks. Call it only after the application has independently completed the required claim challenge. Pass trusted MUID keys when signer identity must be authenticated. It is not available to reference claims.
- `markFailed()`: record the application's failed challenge result; not available to reference claims.
- `markSignatureInvalid()`: record the application's signature-failure result.

`verifiedAt` is a defensive Date copy of the time `markVerified()` was called. Moving to pending, failed, or signature-invalid clears it.

**Hydration rule:** `fromJSON()` and `fromBundle()` treat a persisted `verified` value as untrusted and downgrade it to `unverified` with `verifiedAt === null`. The JSON/database record cannot prove that an external challenge occurred. The application must repeat or otherwise authenticate its external challenge evidence before calling `markVerified()` again.

## 9. Serialization and persistence

### Full record

`MajikSLinkJSON` is the version-2 full record. It contains:

```text
version, id, user_id, muid, domain, subdomain, path, url, query_params,
hash, v_code, source, claim_type, verification_method, status,
timestamp, verified_at, signature
```

The nested `signature` is a Signature V2 JSON record for newly created records. Legacy V1 JSON remains accepted and is normalized to V2 without re-signing its historical payload.

The parser requires the exact schema and rejects missing or unknown root fields.

### Compact record

`MajikSLinkCompactJSON` is the same metadata shape without `signature`. It is suitable for a database row or document. It does not contain the detached artifact or a storage-provider-specific object key.

### Bundle

`MajikSLinkBundle` contains exactly:

| Field | Meaning |
|---|---|
| `version` | Bundle wrapper version 1 |
| `compact` | Full compact metadata record |
| `mjksig` | Detached MJKSIG Blob containing exactly one SLink signature |

The wrapper version is independent of record, canonical, signature, and MJKSIG container versions.

### Recommended persistence flow

1. Call `const bundle = slink.toBundle()`.
2. Store `bundle.compact` in the database.
3. Store `bundle.mjksig` in object storage under an application-derived key, such as `slink/users/<user-id>/<slink-id>.mjksig`.
4. Prefer storing the artifact before inserting the database row. Use idempotent writes and clean up an orphaned artifact if the database write fails.
5. Load the artifact when a caller needs a complete SLink, not for ordinary metadata-only list views.
6. Reconstruct with `await MajikSLink.fromBundle(compactRecord, artifact)`.

The SDK does not depend on Supabase, R2, or any particular storage provider.

### Public serialization methods

| Method | Result | Behavior |
|---|---|---|
| `toJSON()` | `MajikSLinkJSON` | Fresh full JSON snapshot, including signature JSON |
| `fromJSON(input)` | `MajikSLink` | Bounded exact-schema hydration; parses shape but does not verify the signature |
| `toCompact()` | `MajikSLinkCompactJSON` | Fresh metadata-only snapshot |
| `toBundle()` | `MajikSLinkBundle` | Fresh compact snapshot plus detached MJKSIG Blob |
| `fromBundle(bundle)` | `Promise<MajikSLink>` | Validates the envelope and verifies its signature against embedded keys |
| `fromBundle(compact, artifact)` | `Promise<MajikSLink>` | Same validation using separate inputs |
| `serialize()` / `toString()` | Base64 string | Full JSON encoded as canonical padded Base64 |
| `deserialize(base64)` | `MajikSLink` | Bounded Base64/UTF-8/JSON parsing followed by full-record hydration |

`fromJSON()` intentionally does not establish signer identity, URL ownership, or cryptographic validity. Call `verify()` after hydration. `fromBundle()` performs embedded-key signature verification as part of reconstruction.

## 10. URL utility subpath

Import the utility API from `@majikah/majik-slink/utils`.

| Export | Behavior |
|---|---|
| `toURL(input)` | Parses an absolute URL and returns a fresh WHATWG URL. Does not enforce SLink eligibility. |
| `normalizeSLinkUrl(input)` | Returns a fresh URL after SLink HTTP(S), credential, size, and registered-domain checks. |
| `filterUrlQueryParams(input, options)` | Returns a new URL with decoded, case-sensitive query names included or excluded; preserves retained entry order and duplicates. |
| `isSLinkEligibleUrl(input)` | Returns false rather than throwing for malformed or ineligible SLink URLs. |
| `getUrlInfo(input)` | Returns normalized `UrlInfo`; throws when the URL is ineligible. |
| `parseUrlInfo(input)` | Lower-level parser returning `UrlInfo | null`. |
| `normalizeSLinkUrlInput(input)` | Returns a normalized eligible URL string. |
| `normalizeQueryParamsPolicy(input?)` | Validates and normalizes a signed query policy. |
| `buildCanonical(...)` | Reconstructs the canonical string from parsed URL components and policy. |
| `detectSource(sld)` | Returns the source category inferred from the registered domain's second-level label. |
| `defaultVerificationMethod(claimType)` | Returns the default challenge method for a claim. |

The query utility filter uses `include`/`exclude`, which is separate from the signed policy's `allowlist`/`exclude` modes. Its key list may be empty. `toURL()` alone is only URL parsing; use the SLink-specific normalization/eligibility functions before treating an address as eligible.

## 11. Input ceilings and hostile-input behavior

SLink-specific bounds are exported from the main package entry:

| Constant | Value | Applied to |
|---|---:|---|
| `MAX_SLINK_JSON_BYTES` | 1,048,576 bytes (1 MiB) | Full/compact JSON ingress and full JSON serialization |
| `MAX_SLINK_JSON_BASE64_CHARS` | 1,398,104 characters | Base64 transport ceiling derived from the JSON byte limit |
| `MAX_SLINK_MJKSIG_BYTES` | 1,048,576 bytes (1 MiB) | Complete detached artifact, including MJKSIG header |
| `MAX_SLINK_URL_CHARS` | 8,192 UTF-16 code units | Raw and normalized URL input |
| `MAX_SLINK_QUERY_PARAM_ENTRIES` | 256 | Total decoded query entries, including duplicate names |
| `MAX_SLINK_QUERY_PARAM_KEYS` | 64 | Keys in an allowlist/exclusion policy |
| `MAX_SLINK_QUERY_PARAM_KEY_CHARS` | 256 | Length of one policy key |
| `MAX_SLINK_IDENTIFIER_CHARS` | 256 UTF-16 code units | SLink ID, user ID, and MUID |
| `MAX_SLINK_JSON_DEPTH` | 16 | Caller-supplied JSON nesting |
| `MAX_SLINK_JSON_NODES` | 2,048 | Caller-supplied JSON value count |

Untrusted JSON ingress:

- Requires plain objects with own enumerable data properties.
- Rejects accessors without invoking them, cycles, exotic prototypes, sparse arrays, symbols, forbidden prototype-related keys, non-finite numbers, and non-JSON values.
- Rejects ordinary JSON object ingress while `Object.prototype` is polluted.
- Copies accepted data before passing it into the Signature parser.
- Enforces byte, depth, and node ceilings.

Base64 ingress:

- Requires canonical padded Base64.
- Applies the encoded ceiling before decoding.
- Rejects oversized decoded bytes and malformed UTF-8.
- Applies the JSON preflight and full-record validation.

Binary ingress:

- Accepts `Blob`/`File`, `Uint8Array`, or `ArrayBuffer`.
- Enforces the artifact size before reading/copying.
- Uses native platform accessors and copies bytes before asynchronous CBOR parsing.
- Rejects shared-memory byte sources.
- Requires a single-signature envelope and rejects unrelated policy, seal, chain-anchor, and file-version metadata.
- Delegates CBOR framing, schema, algorithm/key validation, and cryptographic primitives to Majik Signature.

These checks reduce parser and resource-exhaustion exposure; they do not make all surrounding application behavior secure. In particular, they do not provide SSRF protection or safe URL fetching.

## 12. Mutability and defensive-copy guarantees

- A returned `MajikSLink` instance is frozen; status fields can be changed only through its explicit status methods.
- `timestamp` and `verifiedAt` return new Date instances.
- `queryParams` returns a defensive snapshot; its key list is not shared with internal state.
- `signature` returns an independent Signature V2 record.
- `signatureJSON`, `toJSON()`, and `toCompact()` return detached snapshots.
- `toBundle()` creates a new compact snapshot and a new MJKSIG Blob.

## 13. Migration from Signature V1

- SLink continues to read legacy V1 signature JSON and V1 MJKSIG artifacts through Majik Signature's migration reader.
- V1 signatures are normalized to V2 runtime records while preserving their historical payload version; they are not re-signed.
- New signatures use Signature V2 and new detached artifacts use the V2 MJKSIG envelope.
- SLink record version 2, bundle wrapper version 1, and canonical prefix `majik-slink-v1:` remain unchanged.
- Verification APIs are asynchronous. Await `verify()`, `verifySignature()`, `markVerified()`, and `fromBundle()`.
- If the caller selects a non-default profile, provision all selected keys before signing and resolve the matching authenticated public-key set during trusted verification.

## 14. Errors

All SLink-specific errors extend `MajikSLinkError`.

| Error | Typical cause |
|---|---|
| `MajikSLinkValidationError` | Invalid URL, identifier, claim, query policy, or state transition |
| `MajikSLinkSigningError` | Locked key, missing signing key, or signing failure |
| `MajikSLinkSerializationError` | Malformed/oversized JSON, Base64, bundle, or detached artifact |

Cryptographic verification failures are returned as a `VerificationResultV2` with `valid: false` and a reason; they are not all thrown as SLink errors. Input-format and parser failures throw.

## 15. Development and release validation

Useful scripts:

```bash
npm run typecheck
npm test
npm run test:hardening
npm run test:fuzz
npm run build
npm run release:check
```

`npm run release:check` runs typecheck, the full test suite, build, and `npm pack --dry-run`. CI tests Node.js 22.12.0 and 24. Publishing is driven by a `v*` Git tag and the repository's publish workflow; do not create that tag until the release commit has been reviewed and approved.
