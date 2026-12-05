# Majik SLink

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white)](https://www.thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=plastic&label=Sponsors) ![npm](https://img.shields.io/npm/v/@majikah/majik-slink) ![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)

**Majik SLink** is a TypeScript library for cryptographically binding a Majik identity to a public URL. It supports ownership, attribution, and reference claims, with deterministic URL canonicalization and hybrid Ed25519 + ML-DSA-87 signatures through `@majikah/majik-signature`.

## Architecture

A `MajikSLink` always holds a complete `MajikSignature` instance. The SLink record model is now version 2. Its signed canonical URL remains on the `majik-slink-v1:` format because this storage redesign does not change the content or meaning of the signed bytes. The signature includes the signer's public keys, so a serialized SLink can be verified offline without first resolving those keys from MUID.

For cloud persistence, keep metadata and the cryptographic artifact separate:

- **Supabase:** persist `MajikSLinkCompactJSON`, produced by `toCompact()`. This is the SLink JSON shape with only the `signature` property omitted.
- **Object storage:** persist the detached `.mjksig` Blob produced by `toBundle()`, for example in Cloudflare R2.
- **Reconstruction:** pass the compact JSON and detached artifact to `MajikSLink.fromBundle()`.

The SDK does not depend on Supabase, Cloudflare, R2, or a particular storage provider. The application derives its object key from the SLink ID and owner ID.

## Key Features

- Deterministic URL canonicalization: strips query parameters, fragments, credentials, and trailing path slashes before signing.
- Claim types: `ownership`, `attribution`, and `reference`.
- Self-contained hybrid signatures: full Ed25519 and ML-DSA-87 public keys are embedded in the signature record.
- Offline cryptographic verification with embedded public keys.
- Optional identity verification against externally authenticated MUID public keys.
- Metadata-only database projections and detached CBOR-based `.mjksig` artifacts.
- Bundle reconstruction from `Blob`, `File`, `Uint8Array`, or `ArrayBuffer`.
- DNS TXT and page-content challenge helpers.

## Installation

```bash
npm install @majikah/majik-slink @majikah/majik-key @majikah/majik-signature
```

Node.js `>=22.12.0` is required.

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
  "https://github.com/majikah/repo?utm_source=example#readme",
  key,
  "user_abc123",
  "muid_xyz987",
  { claimType: "ownership" },
);

console.log(slink.cleanUrl);
console.log(slink.vCode);
console.log(slink.signature.signerId);
```

### Verify a signature

The full signature contains the public keys needed for standalone verification:

```typescript
const result = slink.verify();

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
const trustedResult = slink.verify(trustedKeys);
```

You should also perform the relevant DNS TXT or page-content challenge check before marking an ownership or attribution claim as verified. Cryptographic verification alone does not prove control of the target URL.

A static helper is also available:

```typescript
const result = MajikSLink.verifySignature(slink.toJSON());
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
console.log(slink.verify().valid);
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
// Includes signature: MajikSignatureJSON.

const compactJson = slink.toCompact();
// Same metadata, with the signature property omitted.

const restoredFromJson = MajikSLink.fromJSON(fullJson);
```

Use full JSON when a self-contained JSON representation is required. Use compact JSON plus the detached artifact for cloud persistence.

## API Overview

| API | Description |
|---|---|
| `MajikSLink.create()` | Create and sign a SLink |
| `MajikSLink.generateChallenge()` | Generate URL challenge metadata without signing |
| `slink.verify()` | Verify with embedded keys |
| `slink.verify(publicKeys)` | Verify against supplied keys, such as keys resolved through MUID |
| `MajikSLink.verifySignature()` | Static full-JSON verification |
| `slink.toJSON()` | Export full JSON with the complete signature |
| `MajikSLink.fromJSON()` | Reconstruct from full JSON |
| `slink.toCompact()` | Export metadata without the signature |
| `slink.toBundle()` | Export compact JSON and a detached MJKSIG Blob |
| `MajikSLink.fromBundle()` | Reconstruct from compact JSON and a FileLike artifact |
| `slink.serialize()` / `deserialize()` | Base64 transport of the full JSON representation |

## Verification Model

SLink has two distinct verification concerns:

1. **Cryptographic validity:** the embedded Ed25519 and ML-DSA-87 public keys verify the signature over the canonical SLink URL.
2. **Identity and claim validity:** an application authenticates the signer keys through MUID and independently checks the DNS TXT or page-content challenge according to the claim type.

Do not treat embedded public keys as proof of real-world identity. The SDK makes offline cryptographic verification possible; the application remains responsible for authenticating the MUID-to-key relationship and the URL-control claim.

## License

Apache-2.0
