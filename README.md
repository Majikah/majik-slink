# Majik SLink

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-slink) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-slink) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-slink)](https://badge.socket.dev/npm/package/@majikah/majik-slink) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig)

**Majik SLink** is a TypeScript library for creating URL attestations signed by a MajikKey and verifying their cryptographic integrity. It defines deterministic URL canonicalization, signed query-parameter policies, claim metadata, crypto-agile Signature V2 profiles, and a compact-record plus detached-artifact persistence format.

A valid SLink signature proves that the selected signing keys signed the canonical URL payload. It does **not**, by itself, prove that the signer controls the URL, that a MUID belongs to that signer, or that a DNS/page challenge was completed. Applications must perform those external trust checks.



[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

[![Majik SLink](https://github.com/user-attachments/assets/f19b364d-2528-4dbe-b322-b37dfefdbd13)](https://majikah.solutions/products/majik-slink)

[![Click here to learn more about MajikSLink](https://img.shields.io/badge/Learn_more_about_MajikSLink-EA7F05?style=for-the-badge)](https://majikah.solutions/products/majik-slink) [![Click here to learn more about MajikUniversalID](https://img.shields.io/badge/Learn_more_about_Majik_Universal_ID-EA7F05?style=for-the-badge)](https://majikah.solutions/products/majik-universal-id)

---

## At a glance

- Fixed default hybrid signature profile: **Ed25519 + ML-DSA-87**.
- Explicit selection of supported signature-purpose KeyIds through Majik Signature's registry.
- URL query policies: `all`, `allowlist`, `exclude`, and `none`.
- Claims for `ownership`, `attribution`, and `reference`.
- Embedded public keys for offline cryptographic verification; optional authenticated MUID key verification.
- Full JSON, compact metadata, and detached `.mjksig` CBOR persistence.
- Bounded, strict parsing for untrusted JSON, Base64, URLs, and detached artifacts.
- Separate `@majikah/majik-slink/utils` entry point for URL helpers.

## Architecture

SLink keeps responsibilities separated:

| Package | Responsibility |
|---|---|
| `@majikah/majik-key` | Key identity, key material, key lifecycle, and namespaced KeyIds |
| `@majikah/majik-signature` | Signature/hash registries, Signature V1/V2, verification, and MJKSIG CBOR |
| `@majikah/majik-slink` | URL normalization, canonical resource identity, query policy, claims, and SLink persistence |

The SLink JSON record remains version 2, the bundle wrapper remains version 1, and the canonical signing prefix remains `majik-slink-v1:`. Moving from Signature V1 to V2 or changing the signing algorithm does not change the canonical URL identity.

For storage, persist `toCompact()` metadata in the database and the detached `toBundle().mjksig` Blob in object storage. The SDK does not depend on Supabase, Cloudflare R2, or a specific storage provider.

## Requirements and installation

Node.js **22.12.0 or later** is required. CI currently tests Node.js 22.12.0 and 24.

```bash
npm install @majikah/majik-slink @majikah/majik-key @majikah/majik-signature
```

## Quick start

Create a key, sign a URL, and verify the cryptographic signature:

```typescript
import { MajikKey } from "@majikah/majik-key";
import { MajikSLink } from "@majikah/majik-slink";

const mnemonic = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  mnemonic,
  process.env.MAJIK_KEY_PASSPHRASE!,
  "My SLink signing key",
);

const slink = await MajikSLink.create(
  "https://www.youtube.com/watch?v=abc123",
  key,
  "user_abc123",
  "muid_xyz987",
);

const result = await slink.verify();

if (!result.valid) {
  throw new Error(result.reason ?? "SLink signature verification failed");
}

console.log(slink.vCode);
console.log(slink.signerId);
console.log(slink.algorithms);
```

This verifies the signature against the public keys embedded in the record. To authenticate the signer identity, resolve the expected MUID through a trusted source and pass that MUID's authenticated, algorithm-tagged public keys to `verify()`. To establish ownership or attribution, independently check the corresponding DNS TXT or page-content challenge. SLink does not perform that network check for you.

## Query-parameter policies

The default `{ mode: "all" }` authenticates every decoded query entry. Choose a narrower policy only when excluded query values are not part of the trusted resource identity.

```typescript
const all = await MajikSLink.create(url, key, userId, muid);

const video = await MajikSLink.create(url, key, userId, muid, {
  queryParams: { mode: "allowlist", keys: ["v"] },
});

const withoutTracking = await MajikSLink.create(url, key, userId, muid, {
  queryParams: { mode: "exclude", keys: ["ref", "utm_source"] },
});

const noQueryValues = await MajikSLink.create(url, key, userId, muid, {
  queryParams: { mode: "none" },
});
```

Names are matched case-sensitively after WHATWG `URLSearchParams` decoding. Duplicate selected entries and their original order are retained. Allowlist/exclusion keys are sorted and deduplicated before persistence. The policy itself is part of the signed canonical payload.

## Choosing a signature profile

New SLinks use the fixed Ed25519 + ML-DSA-87 profile unless `algorithms` is explicitly supplied. Profiles are exact: SLink does not silently append a default algorithm or substitute an unavailable one.

```typescript
import { KeyId, MajikKey } from "@majikah/majik-key";
import { MajikSLink } from "@majikah/majik-slink";

const mnemonic = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  mnemonic,
  process.env.MAJIK_KEY_PASSPHRASE!,
  "ML-DSA-65 signing key",
  { keys: [KeyId.ML_DSA_65] },
);

const slink = await MajikSLink.create(url, key, userId, muid, {
  algorithms: [KeyId.ML_DSA_65],
});

const result = await slink.verify(undefined, {
  requiredAlgorithms: [KeyId.ML_DSA_65],
});
```

Every requested signing key must already be provisioned on the unlocked MajikKey. Supported profiles and experimental status come from the Majik Signature/Majik Key registries. See the API reference for profile constraints and exact-set verification semantics.

## Detached persistence

```typescript
const bundle = slink.toBundle();

// Store bundle.compact in the database.
await database.insert(bundle.compact);

// Store bundle.mjksig separately in object storage.
await objectStorage.put(storageKey, bundle.mjksig);

// Reconstruct when the full signature is needed.
const restored = await MajikSLink.fromBundle(
  bundle.compact,
  bundle.mjksig,
);
```

`fromBundle()` validates the compact metadata, bounded MJKSIG artifact, single-signature envelope, signature, and canonical hash/verification code. Untrusted persisted `verified` status is downgraded to `unverified` during hydration; the application must re-establish external challenge evidence.

## URL utility subpath

Import URL helpers without importing the SLink class:

```typescript
import {
  toURL,
  normalizeSLinkUrl,
  filterUrlQueryParams,
  isSLinkEligibleUrl,
  getUrlInfo,
} from "@majikah/majik-slink/utils";

const parsed = normalizeSLinkUrl("https://example.com/path?ref=docs");
const filtered = filterUrlQueryParams(parsed, {
  mode: "exclude",
  keys: ["ref"],
});

if (isSLinkEligibleUrl(filtered)) {
  console.log(getUrlInfo(filtered).domain);
}

const anyAbsoluteUrl = toURL("https://example.com");
```

`toURL()` performs WHATWG URL parsing; it does not by itself enforce SLink's HTTP(S), credential, and registered-domain eligibility rules. Use `normalizeSLinkUrl()` or `getUrlInfo()` when those SLink checks are required. Eligibility is not ownership proof or SSRF protection.

## Documentation

- [API Reference](API_REFERENCE.md) — public methods, types, serialization contracts, limits, trust model, migration, and security behavior.
- [Changelog](CHANGELOG.md) — release history and changes.

## Contributing

If you want to contribute or help extend support to more platforms or file formats, reach out via email. All contributions are welcome!

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-signature](https://github.com/Majikah/majik-slink)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)
