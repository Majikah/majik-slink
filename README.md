# Majik SLink

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white)](https://www.thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=plastic&label=Sponsors) ![npm](https://img.shields.io/npm/v/@majikah/majik-slink) ![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)

**Majik SLink** is a TypeScript library for cryptographically binding a Majik identity to a public URL. It supports ownership, attribution, and reference claims, with deterministic URL canonicalization and crypto-agile signatures through `@majikah/majik-signature`. Its fixed default profile is hybrid Ed25519 + ML-DSA-87; callers may explicitly select other implemented signature-purpose KeyIds.

## Architecture

A `MajikSLink` holds a complete `MajikSignatureRecordV2`. New records use Signature V2 and, by default, the fixed Ed25519 + ML-DSA-87 profile exported as `DEFAULT_SLINK_SIGNATURE_ALGORITHMS`. Callers can select an exact set of registered signature-purpose KeyIds per SLink. Legacy V1 signature records are accepted and normalized to V2 with their original payload version preserved; they are not re-signed. The signed canonical URL remains on the `majik-slink-v1:` format because signature algorithms do not change URL identity or canonical bytes. The signature embeds algorithm-tagged public keys, allowing standalone verification without first resolving keys from MUID.

For cloud persistence, keep metadata and the cryptographic artifact separate:

- **Supabase:** persist `MajikSLinkCompactJSON`, produced by `toCompact()`. This is the SLink JSON shape with only the `signature` property omitted.
- **Object storage:** persist the detached `.mjksig` Blob produced by `toBundle()`, for example in Cloudflare R2.
- **Reconstruction:** pass the compact JSON and detached artifact to `MajikSLink.fromBundle()`.

The SDK does not depend on Supabase, Cloudflare, R2, or a particular storage provider. The application derives its object key from the SLink ID and owner ID.

## Key Features

- Deterministic URL canonicalization with a signed query policy: include all parameters (default), allowlist selected keys, exclude selected keys, or exclude query parameters.
- Query parameter names are matched case-sensitively after URLSearchParams decoding; duplicate selected entries and their original order are preserved.
- Fragments and embedded credentials are excluded; credential-bearing URLs are rejected.
- Claim types: `ownership`, `attribution`, and `reference`.
- Crypto-agile Signature V2 profiles using Majik Key's namespaced KeyIds and Majik Signature's handler registry; the default remains Ed25519 + ML-DSA-87.
- Self-contained signatures: algorithm-tagged public keys for every selected profile are embedded in the signature record.
- Offline cryptographic verification with embedded public keys.
- Optional identity verification against externally authenticated MUID public keys.
- Metadata-only database projections and detached CBOR-based `.mjksig` artifacts.
- Bundle reconstruction from `Blob`, `File`, `Uint8Array`, or `ArrayBuffer`.
- DNS TXT and page-content challenge helpers.

## Installation

The main package is available from `@majikah/majik-slink`. URL-processing helpers can be imported independently from `@majikah/majik-slink/utils`.

```bash
npm install @majikah/majik-slink @majikah/majik-key @majikah/majik-signature
```

Node.js `>=22.12.0` is required. CI validates Node.js `22.12.0` and Node.js `24`.

## Quick Start

### Create a SLink

```typescript
import { MajikKey } from "@majikah/majik-key";
import { MajikSLink } from "@majikah/majik-slink";

const mnemonic = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  mnemonic,
  "my-passphrase",
  "My Signing Key",
);

const slink = await MajikSLink.create(
  "https://www.youtube.com/watch?v=abc123&utm_source=example",
  key,
  "user_abc123",
  "muid_xyz987",
  {
    claimType: "attribution",
    queryParams: {
      mode: "allowlist",
      keys: ["v"],
    },
  },
);

console.log(slink.cleanUrl); // https://www.youtube.com/watch
console.log(slink.queryParams); // { mode: "allowlist", keys: ["v"] }
console.log(slink.vCode);
console.log(slink.signature.signerId);
```

### Choose which query parameters are signed

The default is `{ mode: "all" }`, so every query parameter is authenticated:

```typescript
const allParams = await MajikSLink.create(url, key, userId, muid);
```

Use an allowlist when a subset identifies the resource, such as a YouTube video's `v` parameter:

```typescript
const video = await MajikSLink.create(url, key, userId, muid, {
  queryParams: { mode: "allowlist", keys: ["v"] },
});
```

Use an exclusion list when nearly every parameter identifies the resource but a few are incidental, such as tracking values:

```typescript
const withoutTracking = await MajikSLink.create(url, key, userId, muid, {
  queryParams: { mode: "exclude", keys: ["utm_source", "ref"] },
});
```

With `exclude`, every parameter except the listed decoded names is signed. This is the inverse of `allowlist`. Exclude all query values with `{ mode: "none" }`. All four modes are persisted in `query_params` and cryptographically bound to the signature. `generateChallenge(url, policy)` accepts the same optional policy so previews match the eventual SLink.

### Choose a signature profile

New SLinks use the fixed hybrid profile exported by the package:

```typescript
import {
  DEFAULT_SLINK_SIGNATURE_ALGORITHMS,
  MajikSLink,
} from "@majikah/majik-slink";

const slink = await MajikSLink.create(url, key, userId, muid);
console.log(DEFAULT_SLINK_SIGNATURE_ALGORITHMS);
// ["classic:ed25519", "pq:ml-dsa-87"]
console.log(slink.algorithms);
console.log(slink.signerId);
```

Select a different registered signature profile by passing namespaced Majik Key IDs:

```typescript
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikSLink } from "@majikah/majik-slink";

const mnemonic = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  mnemonic,
  "my-passphrase",
  "My Signing Key",
  { keys: [KeyId.ML_DSA_65] },
);

const slink = await MajikSLink.create(url, key, userId, muid, {
  algorithms: [KeyId.ML_DSA_65],
});

const verified = await slink.verify(undefined, {
  requiredAlgorithms: [KeyId.ML_DSA_65],
});
```

The selected set is used exactly as supplied after canonical registry ordering. SLink does not silently add the default pair or substitute an algorithm. Selected keys must already exist on the unlocked `MajikKey`; provision optional keys with `MajikKey.create(..., { keys })` or `key.addKeys(...)` before signing. Majik Signature's registry is authoritative: unknown, duplicate, reserved, unsupported, unimplemented, KEM, key-agreement, and wallet KeyIds are rejected. Stable SLH-DSA profiles are available where registered; experimental profiles such as Falcon must be selected explicitly.

`requiredAlgorithms` is an exact verification policy, not a minimum or subset requirement: the signature record's complete algorithm set must match. It can be passed as the second argument to `slink.verify()` or the third argument to `MajikSLink.verifySignature()`. The same option is accepted by `markVerified()`.

Changing a signing profile does not change the SLink record schema, bundle wrapper, canonical URL prefix, hash, or verification code. Algorithm IDs are committed by the nested Signature V2 record.

### URL utilities

The dedicated `./utils` subpath exposes URL helpers without requiring consumers to import the SLink class:

```typescript
import {
  toURL,
  normalizeSLinkUrl,
  filterUrlQueryParams,
  isSLinkEligibleUrl,
  getUrlInfo,
} from "@majikah/majik-slink/utils";

const url = toURL("https://www.youtube.com/watch?v=abc123");

const withoutTracking = filterUrlQueryParams(url, {
  mode: "exclude",
  keys: ["utm_source", "ref"],
});

const onlyVideoId = filterUrlQueryParams(url, {
  mode: "include",
  keys: ["v"],
});

if (isSLinkEligibleUrl(withoutTracking)) {
  const info = getUrlInfo(withoutTracking);
  console.log(info.domain, info.path, info.queryEntries);
}
```

`toURL()` returns a fresh WHATWG URL object. `normalizeSLinkUrl()` additionally enforces SLink's HTTP(S), credential, size, and registered-domain requirements. `filterUrlQueryParams()` returns a new URL and preserves the original order and duplicate occurrences of the retained query entries. `getUrlInfo()` returns the complete normalized `UrlInfo` or throws a validation error; `isSLinkEligibleUrl()` provides a non-throwing eligibility check. Eligibility is a URL-format/domain check, not proof of ownership or permission to fetch the URL safely.

`MajikSLink.create()`, `MajikSLink.generateChallenge()`, and `slink.isSameResource()` also accept either a string or a URL instance. Inputs are copied and normalized to their `href`; caller-owned URL objects are never mutated.

### Verify a signature

The full signature contains the public keys needed for standalone verification:

```typescript
const result = await slink.verify();

if (result.valid) {
  console.log("Cryptographic signature is valid");
} else {
  console.error(result.reason);
}
```

Standalone verification proves that the embedded keys validate the signature over the canonical URL. It does **not** independently prove that those keys belong to the claimed MUID.

When identity authenticity matters, resolve the signer's keys from a trusted MUID source and supply them:

```typescript
const trustedKeys = await resolvePublicKeysForMuid(slink.muid);
const trustedResult = await slink.verify(trustedKeys);
```

You should also perform the relevant DNS TXT or page-content challenge check before marking an ownership or attribution claim as verified. Cryptographic verification alone does not prove control of the target URL.

A static helper is also available:

```typescript
const result = await MajikSLink.verifySignature(slink.toJSON());
// Or pass trusted public keys as the second argument.
```

### Store a compact record and detached artifact

```typescript
const bundle = slink.toBundle();

// Store only this object in Supabase.
const databaseRecord = bundle.compact;

// Store this Blob in object storage.
const detachedSignature = bundle.mjksig;
```

For Cloudflare R2, the application can derive a deterministic key:

```typescript
const objectKey =
  `slink/users/${slink.userId}/${slink.id}.mjksig`;

await bucket.put(objectKey, detachedSignature, {
  httpMetadata: {
    contentType: "application/vnd.majikah.mjksig",
  },
});

await supabase
  .from("majik_slink")
  .insert(databaseRecord);
```

Upload the artifact before inserting the database row. Since object storage and PostgreSQL do not share an atomic transaction, make uploads idempotent and clean up orphaned artifacts when a subsequent database operation fails.

Do not fetch the artifact for ordinary SLink list operations. Load it only when a caller needs a complete SLink or cryptographic verification.

### Reconstruct a SLink

```typescript
import { MajikSLink } from "@majikah/majik-slink";

// compactRecord comes from Supabase.
// artifact can be a Blob, File, Uint8Array, or ArrayBuffer.
const slink = await MajikSLink.fromBundle(
  compactRecord,
  artifact,
);

console.log(slink.signature.signerId);
console.log((await slink.verify()).valid);
```

The convenience overload accepts the bundle returned by `toBundle()`:

```typescript
const bundle = slink.toBundle();
const restored = await MajikSLink.fromBundle(bundle);
```

Bundle reconstruction validates the MJKSIG container, requires exactly one signature, checks that the signature is for the SLink URL content type, verifies the signature against its embedded keys, and confirms that the stored hash and verification code match the canonical URL.

### Full JSON and compact JSON

```typescript
const fullJson = slink.toJSON();
// Includes a MajikSignatureV2JSON signature record (legacy V1 JSON is still accepted).

const compactJson = slink.toCompact();
// Same metadata, with the signature property omitted.

const restoredFromJson = MajikSLink.fromJSON(fullJson);
```

Use full JSON when a self-contained JSON representation is required. Use compact JSON plus the detached artifact for cloud persistence.

## Serialization Limits and Persistence Contract

SLink uses an explicit persistence boundary. The complete signature belongs in the detached MJKSIG artifact; it must not be duplicated in the compact database record.

### Exact JSON shapes

The full version-2 SLink JSON record contains these fields:

    version, id, user_id, muid, domain, subdomain, path, url, query_params,
    hash, v_code, source, claim_type, verification_method, status,
    timestamp, verified_at, signature


The compact record contains the same metadata fields **without** the signature property. The parser rejects missing fields, unknown fields, and a signature injected into compact metadata. The bundle wrapper is independently versioned and has exactly three fields: version (1), compact (MajikSLinkCompactJSON), and mjksig (Blob).

The compact record is suitable for a Supabase JSON/JSONB column. The MJKSIG artifact is stored separately in object storage. Derive its storage key from the owner and SLink IDs; do not add a storage-provider-specific key to the cryptographic record.

### Input ceilings

The limits are deliberately lower than the generic Majik Signature envelope ceiling because a SLink contains exactly one URL signature and a small metadata record.

| Exported constant | Current limit | Applied to |
|---|---:|---|
| MAX_SLINK_JSON_BYTES | 1 MiB | Full and compact JSON ingress and full JSON serialization |
| MAX_SLINK_MJKSIG_BYTES | 1 MiB | Complete detached MJKSIG artifact, including its header |
| MAX_SLINK_URL_CHARS | 8,192 | Original URL and normalized path inputs |
| MAX_SLINK_IDENTIFIER_CHARS | 256 | SLink ID, user ID, and MUID |
| MAX_SLINK_JSON_DEPTH | 16 | Caller-supplied JSON object nesting |
| MAX_SLINK_JSON_NODES | 2,048 | Caller-supplied JSON object graph |

All limits are enforced before expensive cryptographic reconstruction or binary parsing. Base64 transport is bounded before decoding, must use canonical padded Base64, and is decoded with fatal UTF-8 validation.

### Parsing and verification guarantees

- MajikSLink.fromJSON() accepts only a plain, data-only object with the exact full-record schema. It copies the object and rejects accessors, cycles, sparse arrays, symbols, exotic prototypes, forbidden prototype-related keys, non-finite numbers, excessive nesting, and oversized data.
- MajikSLink.fromBundle() validates the compact schema before reading the artifact. It checks the artifact size before reading it, accepts only Blob, File, Uint8Array, or ArrayBuffer, requires a single-signature envelope with no unrelated policy, seal, chain-anchor, or file-version metadata, verifies the signature, and recomputes the canonical URL hash and verification code.
- MajikSLink.deserialize() requires canonical Base64 and valid UTF-8, applies encoded/decoded size ceilings, then validates the full JSON schema.
- fromJSON() validates record structure and signature shape but does not itself establish signer identity or complete cryptographic trust. Await verify(); when signer identity matters, supply an MUID-authenticated ExpectedSignerV2 descriptor (or the legacy V1 MUID key descriptor, which is converted to V2 form). DNS TXT or page-content proof remains a separate application-level check.
- The v1 canonical payload covers registered domain, subdomain, path, the normalized `query_params` policy, and the selected query name/value pairs. The default `{ mode: "all" }` signs every query entry. `{ mode: "allowlist", keys: ["v"] }` signs only matching YouTube video IDs and ignores unlisted tracking or context parameters. `{ mode: "exclude", keys: ["utm_source", "ref"] }` signs every query entry except those named keys. `{ mode: "none" }` signs no query values. The policy itself is included in the canonical payload, so changing it invalidates the signature.
- Query names are matched case-sensitively after WHATWG `URLSearchParams` decoding. Duplicate occurrences of signed entries and their order are retained. Allowlist and exclusion keys are deduplicated and sorted in the stored policy. No parameter names are automatically treated as tracking noise.
- Scheme, port, and fragment remain outside the signed payload. Query parameters excluded by the selected policy are also unauthenticated; never use excluded query values as a trusted resource selector or fetch target. Embedded username/password URL credentials are rejected.
- The signature authenticates the canonical URL payload and its signed timestamp. Fields such as id, user_id, muid, source, claim_type, verification_method, status, and verified_at are application/database metadata and are not bound by that URL signature. Protect them with server-side authorization and database policies; never treat a client-supplied verified status as proof that a challenge was completed.
- The SDK does not fetch or scrape the target URL. It does not prevent an application from making unsafe network requests with user-provided URLs; applications must apply their own SSRF controls, DNS/IP filtering, redirect policy, and request timeouts if they perform URL retrieval.

### Defensive-copy behavior

A MajikSLink instance is frozen. Its status transitions remain available through the explicit markPending(), markVerified(), markFailed(), and markSignatureInvalid() methods. markVerified() is asynchronous and requires a valid Signature V2 record plus a matching hash/code; it also accepts MUID-authenticated V2 signer descriptors or legacy V1 key descriptors. It cannot be used for reference claims. Reference claims also cannot enter pending or failed challenge states. Mutable values are not exposed by reference: timestamp and verifiedAt return new Date objects, signature returns an independent MajikSignatureRecordV2, and signatureJSON, toJSON(), and toCompact() return detached snapshots.

The record version (2), bundle wrapper version (1), MJKSIG container version, and canonical signing protocol version are separate contracts. Query-parameter policy is part of the existing v1 canonical payload; the signing prefix remains exactly `majik-slink-v1:`.

## API Overview

| API | Description |
|---|---|
| `MajikSLink.create()` | Create and sign a SLink |
| `MajikSLink.generateChallenge()` | Generate URL challenge metadata without signing |
| `await slink.verify()` | Verify with embedded V2 keys |
| `await slink.verify(expectedSigner, options)` | Verify against trusted keys and optionally require an exact algorithm set |
| `await MajikSLink.verifySignature()` | Static full-JSON V2 verification, with V1 input compatibility |
| `slink.toJSON()` | Export full JSON with the complete signature |
| `MajikSLink.fromJSON()` | Reconstruct from full JSON |
| `slink.toCompact()` | Export metadata without the signature |
| `slink.toBundle()` | Export compact JSON and a detached MJKSIG Blob |
| `MajikSLink.fromBundle()` | Reconstruct from compact JSON and a FileLike artifact |
| `slink.serialize()` / `deserialize()` | Base64 transport of the full JSON representation |

## Verification Model

SLink has two distinct verification concerns:

1. **Cryptographic validity:** the embedded algorithm-tagged public keys verify the Signature V2 record over the canonical SLink URL. The fixed default record includes Ed25519 and ML-DSA-87; explicitly selected profiles are recorded and verified as their own exact algorithm sets.
2. **Identity and claim validity:** an application authenticates the signer keys through MUID and independently checks the DNS TXT or page-content challenge according to the claim type.

Do not treat embedded public keys as proof of real-world identity. The SDK makes offline cryptographic verification possible; the application remains responsible for authenticating the MUID-to-key relationship and the URL-control claim.

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-slink](https://github.com/Majikah/majik-slink)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)
